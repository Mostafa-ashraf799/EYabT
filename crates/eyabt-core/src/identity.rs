// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Node identity: an Ed25519 key pair and the Node ID derived from its public key.
//!
//! The Node ID never depends on a phone number, MAC address or IP (RULES.md §2.3).

use crate::traits::Rng;
use core::fmt;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use eyabt_proto::NodeId;
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

const NODE_ID_DOMAIN: &[u8] = b"eyabt-node-id-v1";
const DERIVE_DOMAIN: &[u8] = b"eyabt-derive-key-v1";

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IdentityError {
    #[error("the random source returned all zeros")]
    WeakRandomness,
    #[error("invalid public key")]
    InvalidPublicKey,
    #[error("signature verification failed")]
    BadSignature,
}

/// Derive the Node ID from a public key: `SHA-256("eyabt-node-id-v1" || public_key)`.
pub fn node_id_from_public_key(public_key: &[u8; 32]) -> NodeId {
    let mut hasher = Sha256::new();
    hasher.update(NODE_ID_DOMAIN);
    hasher.update(public_key);
    NodeId(hasher.finalize().into())
}

/// A node's long-term identity. The secret key is wiped from memory on drop.
pub struct Identity {
    signing: SigningKey,
    node_id: NodeId,
}

impl Identity {
    /// Create a fresh identity from the platform's secure random source.
    pub fn generate(rng: &mut dyn Rng) -> Result<Self, IdentityError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill_bytes(&mut seed[..]);
        if seed.iter().all(|b| *b == 0) {
            return Err(IdentityError::WeakRandomness);
        }
        Ok(Self::from_seed(&seed))
    }

    /// Rebuild an identity from a stored 32-byte secret seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing = SigningKey::from_bytes(seed);
        let node_id = node_id_from_public_key(signing.verifying_key().as_bytes());
        Self { signing, node_id }
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }

    /// Derive a 32-byte secret for another purpose (for example an X25519
    /// key) from this identity, domain-separated by `context`. Different
    /// contexts give unrelated keys, and none reveals the signing key.
    pub fn derive_key(&self, context: &[u8]) -> Zeroizing<[u8; 32]> {
        let seed = Zeroizing::new(self.signing.to_bytes());
        let mut hasher = Sha256::new();
        hasher.update(DERIVE_DOMAIN);
        hasher.update((context.len() as u64).to_be_bytes());
        hasher.update(context);
        hasher.update(&seed[..]);
        Zeroizing::new(hasher.finalize().into())
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print key material.
        f.debug_struct("Identity")
            .field("node_id", &self.node_id)
            .finish_non_exhaustive()
    }
}

/// Verify `signature` over `message` with `public_key` (strict Ed25519 verification).
pub fn verify(
    public_key: &[u8; 32],
    message: &[u8],
    signature: &[u8; 64],
) -> Result<(), IdentityError> {
    let key = VerifyingKey::from_bytes(public_key).map_err(|_| IdentityError::InvalidPublicKey)?;
    let sig = Signature::from_bytes(signature);
    key.verify_strict(message, &sig)
        .map_err(|_| IdentityError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedRng(u8);
    impl Rng for FixedRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for (i, b) in dest.iter_mut().enumerate() {
                *b = self.0.wrapping_add(i as u8);
            }
        }
    }

    struct ZeroRng;
    impl Rng for ZeroRng {
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.fill(0);
        }
    }

    #[test]
    fn node_id_is_derived_from_public_key_only() {
        let a = Identity::from_seed(&[1; 32]);
        let again = Identity::from_seed(&[1; 32]);
        let b = Identity::from_seed(&[2; 32]);
        assert_eq!(a.node_id(), again.node_id());
        assert_ne!(a.node_id(), b.node_id());
        assert_eq!(a.node_id(), node_id_from_public_key(&a.public_key()));
    }

    #[test]
    fn generate_uses_rng_and_rejects_all_zero() {
        let id = Identity::generate(&mut FixedRng(9)).unwrap();
        let same = Identity::generate(&mut FixedRng(9)).unwrap();
        assert_eq!(id.node_id(), same.node_id());
        assert_eq!(
            Identity::generate(&mut ZeroRng).unwrap_err(),
            IdentityError::WeakRandomness
        );
    }

    #[test]
    fn sign_and_verify() {
        let id = Identity::from_seed(&[7; 32]);
        let sig = id.sign(b"hello");
        verify(&id.public_key(), b"hello", &sig).unwrap();
        assert_eq!(
            verify(&id.public_key(), b"hellO", &sig).unwrap_err(),
            IdentityError::BadSignature
        );
        let other = Identity::from_seed(&[8; 32]);
        assert_eq!(
            verify(&other.public_key(), b"hello", &sig).unwrap_err(),
            IdentityError::BadSignature
        );
    }

    #[test]
    fn debug_does_not_leak_secret() {
        let seed = [0xAB; 32];
        let id = Identity::from_seed(&seed);
        let text = format!("{id:?}");
        assert!(text.contains("node_id"));
        assert!(!text.to_lowercase().contains("abababab"));
        assert!(!text.contains("171, 171"));
    }
}

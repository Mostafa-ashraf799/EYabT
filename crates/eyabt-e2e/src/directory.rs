// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::seal::E2eError;
use eyabt_core::{node_id_from_public_key, verify};
use eyabt_proto::NodeId;

const BIND_DOMAIN: &[u8] = b"eyabt-e2e-keybind-v1";
const ANNOUNCE_VERSION: u8 = 1;
/// version + ed25519 key + x25519 key + signature
pub(crate) const ANNOUNCE_LEN: usize = 1 + 32 + 32 + 64;

/// What we need to know about a peer to verify and encrypt to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerKeys {
    pub(crate) signing: [u8; 32],
    pub(crate) agreement: [u8; 32],
}

impl PeerKeys {
    pub fn node_id(&self) -> NodeId {
        node_id_from_public_key(&self.signing)
    }
}

/// A peer's keys, verified: the X25519 key is signed by the Ed25519 identity,
/// and that identity hashes to the node ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyAnnouncement {
    pub node: NodeId,
    pub keys: PeerKeys,
}

pub(crate) fn binding_message(signing: &[u8; 32], agreement: &[u8; 32]) -> Vec<u8> {
    let mut m = Vec::with_capacity(BIND_DOMAIN.len() + 64);
    m.extend_from_slice(BIND_DOMAIN);
    m.extend_from_slice(signing);
    m.extend_from_slice(agreement);
    m
}

pub(crate) fn encode_announce(
    signing: &[u8; 32],
    agreement: &[u8; 32],
    signature: &[u8; 64],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(ANNOUNCE_LEN);
    out.push(ANNOUNCE_VERSION);
    out.extend_from_slice(signing);
    out.extend_from_slice(agreement);
    out.extend_from_slice(signature);
    out
}

impl KeyAnnouncement {
    /// Parse and verify an announcement. Fails unless the signature is valid
    /// and the signing key hashes to a node ID.
    pub fn parse(bytes: &[u8]) -> Result<Self, E2eError> {
        let [ANNOUNCE_VERSION, rest @ ..] = bytes else {
            return Err(E2eError::Malformed);
        };
        if rest.len() != ANNOUNCE_LEN - 1 {
            return Err(E2eError::Malformed);
        }
        let signing: [u8; 32] = rest[..32].try_into().map_err(|_| E2eError::Malformed)?;
        let agreement: [u8; 32] = rest[32..64].try_into().map_err(|_| E2eError::Malformed)?;
        let signature: [u8; 64] = rest[64..].try_into().map_err(|_| E2eError::Malformed)?;
        verify(&signing, &binding_message(&signing, &agreement), &signature)
            .map_err(|_| E2eError::BadSignature)?;
        let keys = PeerKeys { signing, agreement };
        Ok(Self {
            node: keys.node_id(),
            keys,
        })
    }
}

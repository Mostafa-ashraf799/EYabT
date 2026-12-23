# ADR-0009 — Hybrid post-quantum bridge link

Status: accepted (v0.10.0). Closes the link-layer limit of ADR-0006.

## Decision
The link uses `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s`. The pre-shared key is not
configured: it is an ML-KEM-768 secret agreed inside the same handshake.

1. Message 1 (initiator) carries a fresh ML-KEM encapsulation key (1184 B).
2. Message 2 (responder) carries the ciphertext (1088 B); the responder mixes the
   secret in as PSK.
3. Message 3 (initiator) mixes the same secret (psk3) before it is sent.

Noise hashes both payloads into the transcript, so tampering breaks the handshake.
Record keys, and the identity proofs sent afterwards, need both X25519 and ML-KEM.

## Honest limits
* Breaking change: v0.10 links do not talk to v0.9.
* Identities are still Ed25519. This protects recorded traffic, not against a future
  quantum attacker impersonating a node.
* Noise static keys in messages 2 and 3 are only X25519-protected; they are one-off
  keys per link, not identities.
* A link now needs an MTU of at least 1300 bytes (tiny radio links will need fragmentation).
* A remote peer can make the responder do one ML-KEM encapsulation per connection before
  authenticating (cheap; bounded by the listener's pending pool).
* `ml-kem` has not been independently audited; it is combined with X25519, never alone.
* This design follows the Noise PSK rules but has had no formal analysis or external review.

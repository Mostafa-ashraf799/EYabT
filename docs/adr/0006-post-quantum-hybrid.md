# ADR-0006 — Hybrid post-quantum sessions (X25519 + ML-KEM-768)

Status: accepted (v0.7.0)

## Context
A recorded session handshake can be broken later by a quantum computer if it
relies on X25519 alone ("harvest now, decrypt later"). Unicast message bodies are
protected only by keys derived from that handshake.

## Decision
* The e2e Hello carries an ML-KEM-768 (FIPS 203) encapsulation key (request) and
  ciphertext (reply), inside the signed Hello. The root secret is
  `HKDF(dh1 || dh2 || dh3 || ml_kem_ss)`, with the KEM key and ciphertext hashed into
  the HKDF info. Breaking the session needs breaking **both** X25519 and ML-KEM.
* Library: RustCrypto `ml-kem` 0.3 (pure Rust). No custom cryptography.
* The ML-KEM key pair is ephemeral (a fresh 64-byte seed per pending offer, zeroized on drop);
  a retried request reuses the same offer; a retried request gets a byte-identical ciphertext.
* The encapsulation happens only after the Hello signature verified, so unauthenticated
  traffic cannot make a node do KEM work.
* Hello grows from 258 to 1442 (request) / 1346 (reply) bytes. It is still one Control frame.

## Honest limits
* **Only the e2e unicast bodies get post-quantum protection.** The bridge-to-bridge Noise
  link (X25519) does not: a quantum attacker who recorded a tunnel could later read the
  *headers* (source, destination, timing, size) but not unicast bodies. Broadcast bodies are
  signed, not encrypted, so they were never secret.
* **Signatures are still Ed25519.** A future quantum attacker could forge identities then; this
  protects confidentiality of recorded traffic, not future impersonation. An ML-DSA hybrid is future work.
* The `ml-kem` crate states it has not been independently audited. That is why it is
  *combined* with X25519 instead of replacing it.
* Mutation testing: removing the KEM secret from the key, or leaving the KEM data unsigned, is
  caught by tests. Dropping the transcript binding hash is **not** caught: it is redundant
  (the KEM secret already differs per ciphertext) and kept only as defence in depth.

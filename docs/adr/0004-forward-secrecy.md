# ADR-0004: Forward-secret sessions with a hash ratchet

Status: accepted (2026-12-22). Supersedes the static-key sealing in ADR-0003.

## Context
ADR-0003 encrypted each message to the recipient's long-term X25519 key (with a fresh sender
ephemeral). Anyone who recorded traffic and later stole that long-term key could read every
past message to that recipient.

## Decision
- Nodes open a **session** with a signed Hello exchange. Each side contributes a fresh ephemeral
  X25519 key; the Hello signature covers the canonical header, so a Hello is bound to one frame.
- Root secret = **3DH** (ephemeral-ephemeral, ephemeral-static, static-ephemeral). The static terms
  authenticate both sides to each other (with the Ed25519 signatures); the ephemeral term gives
  forward secrecy. Low-order points are rejected.
- Each direction has a **hash chain**. A message key is derived, used once and discarded; the chain key
  moves forward and the old one is zeroized. Late messages keep their key in a bounded skipped-key
  cache (256) until they arrive.
- Ratchet state changes only after a message authenticates, so forged counters cannot burn keys.
- Sessions renew after 10 minutes or 1000 messages and die after an hour (bounds how long a leaked
  chain key matters); 4 sessions per peer, 1024 total.
- Messages are still signed with the sender's Ed25519 key (non-repudiation is **not** a goal, but
  relays and bridges must be able to verify authenticity without any session secret).

## Alternatives considered
- Noise IK/XX per pair end to end: well vetted, but needs ordered delivery or its own reordering
  layer; our mesh delivers out of order, and the hash ratchet handles that directly.
- Full Double Ratchet (adds a DH step per round trip): gives post-compromise security faster than our
  10-minute renewal, but needs bidirectional traffic and more state. Candidate for a later version.

## Consequences / known limits
- A stolen *current* chain key exposes messages until the next renewal (up to 10 minutes / 1000
  messages); old messages stay safe. Renewal is the post-compromise recovery.
- No post-quantum protection: a recorded session could be broken by a future quantum computer.
  A hybrid X25519 + ML-KEM offer needs a vetted ML-KEM crate and a larger Hello.
- A peer who sends a validly signed but undecryptable message can still fill the skipped-key cache
  (bounded to 256 keys); that requires owning an authenticated session.
- An attacker can open sessions with anyone (Hello is open); caps bound the state this can cost.

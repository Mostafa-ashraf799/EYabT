# ADR-0003: End-to-end signatures and encryption; bridge admission

Status: accepted (2026-12-21). The static-key encryption described here was replaced by forward-secret sessions in ADR-0004; the signatures, bridge admission and the other decisions stand.

## Context
After ADR-0002 the tunnel was private and authenticated, but a red-team pass found:
1. `source_id` was an unauthenticated header field: any local node could claim any identity.
2. The bridge learned routes from `header.source` **before** any check, so a forged source
   hijacked traffic (blackhole).
3. Dedup keyed on `packet_id` alone: a forged frame copying a victim's `packet_id` made the
   bridge drop the victim's real frame (dedup poisoning). Headers are visible on local links.
4. Bridges and every relay could read payloads.
5. A flood of forged frames cost nothing to send and filled queues.

## Decision
- New crate `eyabt-e2e`: every `Message` payload is an envelope with the sender's Ed25519 key and
  a signature over the canonical header (hop_limit zeroed) + body. The key must hash to
  `source_id`. Unicast bodies are encrypted to the destination (ephemeral X25519, HKDF-SHA256,
  ChaCha20-Poly1305). Receivers also enforce expiry, clock skew and replay.
- X25519 keys are derived from the identity seed (domain-separated) and published in a signed
  key-binding announcement carried by `Control` Hello frames.
- Bridges get an optional `FrameAdmission` filter. It runs **before** dedup and route learning.
  `eyabt_e2e::admit` is the ready-made rule. Unknown payload types are refused (fail closed).
- Signature checks have their own token bucket so forged floods cannot burn CPU or exhaust the
  real forwarding budget.
- Secure link: initiator proves identity only after verifying the responder (identity hiding
  against active impostors); receive buffer is capped in bytes (16 MiB), not only in frames;
  secrets are zeroized; the listener drives a bounded pool of pending handshakes (total and per IP)
  instead of one slot; local neighbour links are capped per IP.

## Alternatives rejected
- Signing only at the bridge: does not protect end to end and trusts every bridge.
- Using Noise IK/XX per peer pair end to end: needs a session state machine and key discovery
  first; deferred (it would add forward secrecy).
- Dedup keyed on (source, packet_id) without verification: an attacker can still forge `source`.

## Known limits
- No ratchet: if a recipient's long-term key leaks, past captured ciphertext can be read.
- No post-quantum hybrid yet (needs a vetted ML-KEM crate and a larger announcement).
- Headers (source, destination, timing, size) are visible to bridges and local observers.
- A flood of forged frames can still use up the verification budget and delay real frames from
  that link; per-link budgets are future work.
- An attacker sharing an IP with a legitimate peer can occupy that IP's pending-handshake slots.
- Hello is unauthenticated about *who is asking*: anyone can request a peer's public announcement
  (it is public by design).

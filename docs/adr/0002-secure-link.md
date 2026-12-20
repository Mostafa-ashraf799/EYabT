# ADR-0002: Link-level encryption with Noise XX and a bound identity proof

Status: accepted (2026-12-20)

## Context
The bridge tunnel crosses the internet, so it must be confidential, integrity-protected
and authenticated. RULES §6 forbids inventing cryptography.

## Decision
- Wrap any reliable, in-order `Transport` in `SecureLink`: `Noise_XX_25519_ChaChaPoly_BLAKE2s`
  via `snow`. XX means neither side needs to know the other's key in advance.
- Noise static keys are **per link** and not the node identity, so a leaked session says
  nothing about the long-term key. Identity is proven separately: each side signs
  `"eyabt-link-auth-v1" || handshake_hash || role` with its Ed25519 key. The hash binds the
  proof to this session (no replay) and the role byte stops reflection.
- Operators pin the expected remote NodeId (`--tunnel-peer`). `--tunnel-any-peer` exists but is
  labelled as encrypted-but-anonymous.
- Frames are chunked below Noise's 65535-byte limit and reassembled (cap 2 MiB).
- Rekey every 2^20 records; both ends must agree.
- Any protocol violation closes the link. No partial recovery.
- The plaintext tunnel is removed, not kept behind a flag.

## Alternatives rejected
- TLS 1.3: heavier, X.509 baggage, awkward for peer-to-peer identity.
- Using the Ed25519 identity as the Noise static key: couples long-term and session keys.
- Custom handshake: forbidden by RULES §6.

## Consequences / known limits
- Link-level only: the bridge sees headers; end-to-end payload encryption and per-frame source
  signatures are still to do (`source_id` can be spoofed by a local node).
- Listener policy: it accepts a new connection whenever the tunnel is not *authenticated*, so an
  idle squatter cannot lock out the real peer, but an attacker can churn an in-progress
  handshake. A cheap DoS; mitigate later with allow-listed source addresses or QUIC retry tokens.
- No forward secrecy beyond Noise's ephemeral keys plus rekeying; no post-quantum hybrid yet
  (RULES §8: ML-KEM timing is open).

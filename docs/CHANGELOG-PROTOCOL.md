# Protocol changelog

## Frame v1 (2026-12-20)
- First version. Fixed 106-byte big-endian header + payload (see `protocol/SPEC.md`).
- Flags: `ACK_REQUESTED`, `NO_BRIDGE`, `STORE_AND_FORWARD`.

## Secure link v1 (2026-12-20)
- New layer *below* Frame v1 (frames are unchanged): `Noise_XX_25519_ChaChaPoly_BLAKE2s`
  plus an Ed25519 identity proof bound to the handshake hash. See `protocol/SPEC.md`, "Secure link v1".
- Not wire-compatible with the previous plaintext tunnel (which is removed).

## End-to-end layer v1 + Secure link v1.1 (2026-12-21)
- `Message` payloads are now envelopes (signed, and encrypted for unicast); plain-text messages are rejected by verifying bridges. See `protocol/SPEC.md`, "End-to-end layer v1".
- `Control` frames carry only key announcements (Hello) for now.
- Secure link v1.1: the **initiator now sends its identity proof only after verifying the responder's**, so an impostor responder learns nothing about the initiator. Not wire-compatible with v1.0 peers that expected simultaneous proofs.

## End-to-end layer v2 (2026-12-22)
- **Breaking.** Unicast bodies are encrypted inside forward-secret sessions (3DH over signed ephemeral keys + per-message hash ratchet). The static-key "sealed" mode (mode 1) is removed.
- `Control` frames are now exactly the 258-byte Hello (announcement + signed ephemeral offer); the old 130-byte key-only Hello is gone.
- See `protocol/SPEC.md`, "End-to-end layer v2", and ADR-0004.

## Tunnel transports (2026-12-22, v0.6.0)
- Frame v1, Secure link and End-to-end layer are **unchanged**. The tunnel can now run over QUIC
  (`--tunnel-transport quic`) as well as TCP; peers must use the same transport. See ADR-0005.
- New: `--tunnel-punch ADDR` (QUIC NAT hole punching).

## End-to-end layer v3 — hybrid post-quantum (2026-12-22, v0.7.0)
- **Breaking.** Hello now ends with `pq`: ML-KEM-768 encapsulation key (request, 1184 B) or ciphertext (reply, 1088 B), covered by the Hello signature. The session root mixes the ML-KEM shared secret with the three X25519 results. Not compatible with v2 peers. See ADR-0006.

## Rendezvous protocol v1 (2026-12-22, v0.8.0)
- New, separate UDP protocol (magic `EYNR`), described in SPEC.md and ADR-0007. Frame, link and e2e formats are unchanged.

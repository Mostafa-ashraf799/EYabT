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

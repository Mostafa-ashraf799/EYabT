# Protocol changelog

## Frame v1 (2026-12-20)
- First version. Fixed 106-byte big-endian header + payload (see `protocol/SPEC.md`).
- Flags: `ACK_REQUESTED`, `NO_BRIDGE`, `STORE_AND_FORWARD`.

## Secure link v1 (2026-12-20)
- New layer *below* Frame v1 (frames are unchanged): `Noise_XX_25519_ChaChaPoly_BLAKE2s`
  plus an Ed25519 identity proof bound to the handshake hash. See `protocol/SPEC.md`, "Secure link v1".
- Not wire-compatible with the previous plaintext tunnel (which is removed).

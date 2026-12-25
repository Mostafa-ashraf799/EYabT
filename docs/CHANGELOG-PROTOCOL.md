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

## Rendezvous protocol: path probing and relay (2026-12-22, v0.9.0)
- **Breaking for v0.8 rendezvous only**: PEER gained a 16-byte token; new types 6-9. See ADR-0008.

## Secure link v2 (2026-12-22, v0.10.0)
- **Breaking.** Noise XXpsk3 with an ML-KEM-768 secret as PSK (hybrid post-quantum). See ADR-0009.

## Offline mail (2026-12-23, v0.11.0)
- New envelope mode 3 (sealed to a signed X25519 + ML-KEM-768 prekey), mail check-in frame, bridge store-and-forward. Frame v1 and the link are unchanged. See SPEC.md and ADR-0010.
- **Stricter:** signed broadcasts with a lifetime over one hour are now rejected (they could outlive the replay memory).
- v0.10 nodes reject mode 3 and ignore prekey bundles as odd text; upgrade both ends.

## Receipts and a persistent mailbox (2026-12-23, v0.12.0)
- Texts now carry a message ID and are confirmed; unconfirmed ones are resent once as mail. v0.11 nodes would show the new prefix as odd text: upgrade both ends.
- Bridges can keep the mailbox on disk (`--mailbox-file`). Frame and link formats are unchanged. See ADR-0011.

## LAN discovery and neighbour relaying (2026-12-23, v0.13.0)
- New UDP discovery protocol (`EYLD1`), opt-in. Frame, link and e2e formats are unchanged.
- **Fix:** two nodes attached to the same `eyabt-cli` bridge could not reach each other; the bridge now passes frames between its local links (`relay_between_locals`).

## Interactive chat (2026-12-24, v0.14.0)
- No wire changes. `node --chat`, local nicknames.
- **Fix:** text from a peer was printed raw, so it could carry terminal escape sequences. Control and text-reordering characters are now replaced before printing.

## Encrypted neighbour links (2026-12-24, v0.15.0) — breaking
- Node-to-bridge links now run the secure link; older nodes and bridges cannot connect. Upgrade all.
- Mail state file version 3 (adds friends); reads versions 1 and 2.
- Other changes: see ADR-0013 and SECURITY.md.

## Application messages v1 + serial link (2026-12-25, v0.16.0)
- New messages inside encrypted payloads, and serial record framing. Frame v1 unchanged.
  Older nodes would show application messages as odd text; update all nodes together.
- Bridges now relay signed broadcasts between local neighbours.

## Relays, key certificates, state file (2026-12-25, v0.17.0)
- Frame v1 and the secure link are unchanged. New: `EYROT1` certificates (passed by hand),
  `EYID1` identity files and `EYST1` state files (older state files are still read).

# ADR-0015: Multi-hop relays and key protection (v0.17)

- `relay` is a bridge without a tunnel that also dials other relays. Frames are
  flooded to neighbours (only to the destination's link when it is direct), with
  hop limit 8 and duplicate memory. Running it with `--enable` is the consent.
- Links a relay dials do not expire; it sends a signed local check-in every 30 s
  so the other side keeps them. Frame v1 is unchanged.
- Identity files may be encrypted: Argon2id (64 MiB, 3 passes) and
  ChaCha20-Poly1305. The mail state file is always encrypted under a key derived
  from the identity.
- Block list per identity, applied by nodes; relays take `--block`.
- A node ID is its key, so rotation and revocation are signed certificates that
  friends accept by hand. There is no automatic trust transfer.

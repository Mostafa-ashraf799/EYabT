# ADR-0013 — Encrypted neighbour links and hardening

Status: accepted (v0.15.0).

## Decision
* Node-to-bridge TCP links use the same secure link as the tunnel
  (Noise XXpsk3 + ML-KEM-768 + Ed25519 identity). `eyabt-cli` has no plaintext mode.
* The bridge learns which node each link is; a check-in is honoured only on its owner's link.
* `node --bridge ID` pins the bridge; `--connect auto` pins the bridge that answered.
* Per-link rate limit; silent links are dropped (10 s before proving anything,
  120 s after); at most 16 handshakes pending, 4 per address.
* Waiting mail goes only to the link that asked.
* Peers you chose to write to cannot be crowded out of the replay memory or prekey
  list by strangers. Strangers never become your chat target.

## Honest limits
* Without `--bridge`, whoever answers is accepted: encrypted, but possibly the wrong one.
* The bridge itself still sees headers (who writes to whom, when, how much).
* TCP sizes and timing are visible to an observer.
* Identities are free: many machines or many addresses can still fill the 64 slots,
  the mailbox, or the strangers' share of a node's memory.

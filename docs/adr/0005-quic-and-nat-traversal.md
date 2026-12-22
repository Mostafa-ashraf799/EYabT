# ADR-0005 — QUIC tunnel and NAT traversal

Status: accepted (v0.6.0)

## Context
The bridge tunnel ran over TCP only. TCP needs one side to be reachable, suffers
head-of-line blocking on lossy links, and cannot punch through NATs.

## Decision
* New crate `eyabt-transport-quic` (quinn + rustls/ring). `QuicLink` implements the
  same `Transport` contract as `TcpLink`: one bidirectional stream, u32 big-endian
  length prefix, 2 MiB frame cap, bounded inbox/outbox, idle timeout 30 s, keep-alive 10 s.
* **QUIC's TLS is not the identity layer.** The server uses a throw-away self-signed
  certificate and the client accepts any certificate. Identity, mutual authentication
  and the end-to-end secrecy stay in `eyabt-secure` (Noise XX + signed Ed25519 identity)
  and `eyabt-e2e`, exactly as over TCP. A bare `QuicLink` must never be trusted.
  This is the same security model as TCP (where the transport gives nothing at all).
* Server hardening: retry tokens for unvalidated source addresses (anti-spoofing and
  anti-amplification), at most 64 concurrent handshakes, a 10 s handshake deadline,
  one stream only, no datagrams, no unidirectional streams.
* Runner: the listener's bounded pending pool (16 total, 4 per IP) is shared by TCP and
  QUIC. A QUIC dialer retries like the TCP one. An authenticated tunnel is never displaced.
* **NAT traversal (hole punching):** one UDP socket both accepts and dials. The *waiting*
  bridge runs `--tunnel-listen LOCAL --tunnel-punch REMOTE`, which sends packets to the
  other bridge's public address from its fixed port every 500 ms (opening its NAT mapping);
  the other bridge runs `--tunnel-connect` to it from a fixed port. Only one side dials.

## Consequences / honest limits
* Punching is tested on loopback only. It cannot be proven here against real NATs.
  It should work for cone NATs; **symmetric NATs and CGNAT with random port mapping will
  not work**, and there is no relay fallback yet.
* Each side must learn the other's *public* IP:port by some other means (by hand today).
  A rendezvous/STUN-like service (`eyabt-nat`) is future work.
* QUIC adds a second encryption layer under Noise; its only job is DoS resistance and
  loss handling. Its certificate check is intentionally disabled (see above).
* The `ring` rustls provider has no post-quantum TLS groups (a deprecation warning,
  silenced on purpose); post-quantum protection is a separate open item at the Noise/e2e layer.
* Firewalls that block UDP need `--tunnel-transport tcp`.

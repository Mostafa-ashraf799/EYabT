# ADR-0007 — Rendezvous server for automatic NAT traversal

Status: accepted (v0.8.0)

## Context
QUIC hole punching (ADR-0005) needed each side's public address typed by hand.

## Decision
* New crate `eyabt-nat`: a small UDP rendezvous server and the matching client.
  `eyabt-cli rendezvous --listen ADDR`; bridges use `--tunnel-rendezvous ADDR --tunnel-peer ID`.
* The client talks to the server from the **same socket** later handed to QUIC
  (`QuicEndpoint::from_socket`), because a NAT mapping belongs to one local port.
* The bridge with the smaller node id dials; the other punches and accepts.
* **The server is not trusted.** The tunnel still authenticates the pinned peer
  (Noise + Ed25519). A lying server can only cause a failed connection.

## Abuse resistance
* Stateless cookie `HMAC(secret, window || ip || port)` before any signature check.
* Registrations are Ed25519-signed; nobody can register as another node.
* Addresses are released only when both nodes ask for each other.
* Requests are padded to 256 bytes and everything sent for one request is smaller: no amplification.
* Bounded registry (10 000 total, 16 per IP, 90 s TTL) and a signature-check budget.

## Honest limits
* Tested on loopback only, not against real NATs. Symmetric NAT / random CGNAT
  mappings will not work, and there is no relay fallback.
* Discovery happens once at start. If a public address changes later, restart the bridges.
* The server sees who asks for whom, their IP addresses and when (metadata).
* One server, no redundancy. It must have a public UDP address.
* Many users behind one carrier IP share that IP's 16 registrations.

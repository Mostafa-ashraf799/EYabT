# ADR-0008 — Relay fallback when NAT punching fails

Status: accepted (v0.9.0). Supersedes the "no relay" limit of ADR-0007.

## Context
Symmetric NATs and many mobile carriers make direct hole punching fail.

## Decision
* After learning each other's address the bridges **probe** the direct path (5 s), with a
  per-match token only the two of them (and the server) know. Success means a probe was
  acknowledged, i.e. it works both ways. A probe arriving from another port updates the address.
* Each reports the result (signed) and the **server gives both the same verdict**:
  direct only if both succeeded; otherwise relay; otherwise "no route".
* Relaying forwards datagrams between the two registered addresses on the same UDP socket.
  The content is the bridges' own QUIC + Noise (+ e2e) traffic; the server cannot read it.
* **Off by default** (`rendezvous --relay`): it spends the operator's bandwidth.
  Bounds: 100 pairs, 1 MB/s per direction per pair, 60 s idle expiry, a pair exists only
  after both nodes signed for it.
* `--force-relay` skips the direct attempt.

## Wire change
Rendezvous protocol v1 gained PROBE, PROBE_ACK, REPORT, ROUTE and a `token` in PEER.
v0.8 rendezvous clients and servers are not compatible with v0.9.

## Honest limits
* Tested on loopback only. No real NAT has been tried.
* A network that blocks UDP altogether still cannot connect (use TCP with a reachable side).
* The server sees metadata (who, when, how much) and can drop or delay traffic.
* The path is chosen once at start. No switching from relay to direct or back; if the relay
  or an address changes, restart the bridges.
* The rate cap limits each pair, not the server's total bandwidth beyond pairs × cap
  (defaults: up to 200 MB/s in the worst case). Lower `--relay-pairs`/`--relay-kbps` on a small VPS.
* Anyone can register two identities of their own and use an open relay as a tunnel
  between their own machines, within those caps. There is no allow-list yet.
* Forwarded source addresses are not authenticated per packet: someone who can spoof a
  bridge's address could inject junk (rejected by QUIC) and eat that pair's budget.

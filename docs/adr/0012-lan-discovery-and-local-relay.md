# ADR-0012 — LAN discovery and relaying between neighbours

Status: accepted (v0.13.0).

## Decision
* `--discoverable` bridges answer signed UDP queries; `node --connect auto` uses them.
  `--bridge ID` pins one; with several answers and no pin, the node refuses to guess.
* Queries are longer than answers, and answers are rate limited.
* `BridgeConfig::relay_between_locals` (on in the CLI, where each neighbour has its own
  TCP link) passes authenticated frames between local links, never back to the origin.

## Honest limits
* The signature does not bind the IP address: someone on the LAN can forward a genuine
  answer from their own address and sit in the middle (they see headers and can drop
  frames, not read or forge messages).
* IPv4 broadcast only, on the default interface; many guest Wi-Fi networks block it.
* One discoverable bridge per machine and port.
* Every neighbour receives frames for every other neighbour that the bridge passes on.
* Broadcast frames are still not relayed unless `--allow-broadcast`.

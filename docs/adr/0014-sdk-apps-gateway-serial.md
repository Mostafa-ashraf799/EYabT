# ADR-0014: SDK, application messages, gateway and serial links (v0.16)

- Application messages travel inside session-encrypted `Message` frames, marked
  `\0EYAP1`; bridges cannot tell them from texts. Frame v1 is unchanged.
- Consent: files and streams must be accepted; services must be registered;
  the gateway is off until users **and** hosts are listed.
- Gateway: GET only, public addresses only (checked address is the one dialled),
  redirects returned, per-user rate and total data limits.
- Other languages use a JSON-lines API on process pipes, not a C ABI, so the
  no-`unsafe` rule holds and no local port is opened.
- Bluetooth: a framed byte-stream link over a serial device (RFCOMM SPP).
  Bluetooth LE and Wi-Fi Direct are not implemented.
- Bridge: broadcasts are relayed between local neighbours (rate limited, never
  over the tunnel without `--allow-broadcast`); unicast goes only to the link
  that proved it is the destination.

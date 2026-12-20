#!/usr/bin/env python3
"""Independent generator for EYabT Frame v1 test vectors.

It implements protocol/SPEC.md directly (no Rust code involved), so the Rust
codec is checked against a second implementation.
"""
import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent


def frame(ptype, flags, hop, dest, packet_id, source, created, expires, payload):
    dest_kind = 1 if dest is None else 0
    out = struct.pack(">BBHBB", 1, ptype, flags, hop, dest_kind)
    out += packet_id + source + (b"\x00" * 32 if dest is None else dest)
    out += struct.pack(">QQI", created, expires, len(payload))
    out += payload
    return out


unicast = frame(
    ptype=1,
    flags=0b001,
    hop=8,
    dest=b"\xbb" * 32,
    packet_id=bytes(range(1, 17)),
    source=b"\xaa" * 32,
    created=1_766_000_000,
    expires=1_766_003_600,
    payload=b"hello eyabt",
)

broadcast = frame(
    ptype=5,
    flags=0,
    hop=1,
    dest=None,
    packet_id=bytes(0x10 + i for i in range(16)),
    source=b"\xaa" * 32,
    created=1_766_000_000,
    expires=1_766_000_060,
    payload=b"",
)

(HERE / "frame-v1-unicast.hex").write_text(unicast.hex() + "\n")
(HERE / "frame-v1-broadcast.hex").write_text(broadcast.hex() + "\n")
print("unicast  :", len(unicast), "bytes")
print("broadcast:", len(broadcast), "bytes")

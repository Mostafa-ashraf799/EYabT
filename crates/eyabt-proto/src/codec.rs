// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::error::CodecError;
use crate::frame::{Destination, Flags, Frame, Header, NodeId, PacketId, PayloadType};
use crate::version::{is_supported, PROTOCOL_VERSION};
use bytes::{Buf, BufMut, Bytes, BytesMut};

/// Size of the fixed header in bytes.
pub const HEADER_LEN: usize = 106;
/// Maximum payload size accepted (1 MiB).
pub const MAX_PAYLOAD_LEN: usize = 1 << 20;
/// Byte offset of `hop_limit` inside the header.
pub const HOP_LIMIT_OFFSET: usize = 4;

const DEST_NODE: u8 = 0;
const DEST_BROADCAST: u8 = 1;

/// Serialize a frame.
pub fn encode(frame: &Frame) -> Result<Bytes, CodecError> {
    let len = frame.payload.len();
    if len > MAX_PAYLOAD_LEN {
        return Err(CodecError::PayloadTooLarge(len));
    }
    let payload_len = u32::try_from(len).map_err(|_| CodecError::PayloadTooLarge(len))?;
    let h = &frame.header;
    if h.expires_at < h.created_at {
        return Err(CodecError::InvalidLifetime);
    }

    let (dest_kind, dest_bytes) = match h.destination {
        Destination::Node(id) => (DEST_NODE, id.0),
        Destination::Broadcast => (DEST_BROADCAST, [0u8; NodeId::LEN]),
    };

    let mut out = BytesMut::with_capacity(HEADER_LEN + len);
    out.put_u8(PROTOCOL_VERSION);
    out.put_u8(h.payload_type as u8);
    out.put_u16(h.flags.bits());
    out.put_u8(h.hop_limit);
    out.put_u8(dest_kind);
    out.put_slice(&h.packet_id.0);
    out.put_slice(&h.source.0);
    out.put_slice(&dest_bytes);
    out.put_u64(h.created_at);
    out.put_u64(h.expires_at);
    out.put_u32(payload_len);
    out.put_slice(&frame.payload);
    Ok(out.freeze())
}

/// Parse only the fixed header. Returns the header and the declared payload length.
///
/// This is all a relay needs: it never touches the payload.
pub fn decode_header(buf: &[u8]) -> Result<(Header, usize), CodecError> {
    if buf.len() < HEADER_LEN {
        return Err(CodecError::Truncated {
            needed: HEADER_LEN,
            have: buf.len(),
        });
    }

    let mut r = buf;
    let version = r.get_u8();
    if !is_supported(version) {
        return Err(CodecError::UnsupportedVersion(version));
    }
    let payload_type = PayloadType::try_from(r.get_u8())?;
    let flags = Flags::from_bits(r.get_u16())?;
    let hop_limit = r.get_u8();
    let dest_kind = r.get_u8();

    let mut packet_id = [0u8; PacketId::LEN];
    r.copy_to_slice(&mut packet_id);
    let mut source = [0u8; NodeId::LEN];
    r.copy_to_slice(&mut source);
    let mut dest = [0u8; NodeId::LEN];
    r.copy_to_slice(&mut dest);

    let created_at = r.get_u64();
    let expires_at = r.get_u64();
    let declared_len = r.get_u32();

    let destination = match dest_kind {
        DEST_NODE => Destination::Node(NodeId(dest)),
        DEST_BROADCAST => {
            if dest != [0u8; NodeId::LEN] {
                return Err(CodecError::DirtyBroadcastDestination);
            }
            Destination::Broadcast
        }
        other => return Err(CodecError::UnknownDestinationKind(other)),
    };

    if expires_at < created_at {
        return Err(CodecError::InvalidLifetime);
    }
    let payload_len =
        usize::try_from(declared_len).map_err(|_| CodecError::PayloadTooLarge(usize::MAX))?;
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(CodecError::PayloadTooLarge(payload_len));
    }

    let header = Header {
        payload_type,
        flags,
        hop_limit,
        destination,
        packet_id: PacketId(packet_id),
        source: NodeId(source),
        created_at,
        expires_at,
    };
    Ok((header, payload_len))
}

/// Parse a whole frame without copying the payload.
pub fn decode(buf: Bytes) -> Result<Frame, CodecError> {
    let (header, payload_len) = decode_header(&buf)?;
    let total = HEADER_LEN + payload_len;
    if buf.len() < total {
        return Err(CodecError::Truncated {
            needed: total,
            have: buf.len(),
        });
    }
    if buf.len() > total {
        return Err(CodecError::TrailingBytes(buf.len() - total));
    }
    Ok(Frame {
        header,
        payload: buf.slice(HEADER_LEN..total),
    })
}

/// Parse a whole frame from a borrowed slice (copies the payload).
pub fn decode_slice(buf: &[u8]) -> Result<Frame, CodecError> {
    decode(Bytes::copy_from_slice(buf))
}

/// Decrement `hop_limit` in place inside an encoded frame and return the new value.
///
/// Relays call this instead of re-encoding. Fails if the buffer is not a valid
/// header start or if the hop limit is already 0.
pub fn decrement_hop_limit(buf: &mut [u8]) -> Result<u8, CodecError> {
    // Validate before touching anything.
    decode_header(buf)?;
    let Some(slot) = buf.get_mut(HOP_LIMIT_OFFSET) else {
        return Err(CodecError::Truncated {
            needed: HEADER_LEN,
            have: 0,
        });
    };
    if *slot == 0 {
        return Err(CodecError::HopLimitExhausted);
    }
    *slot -= 1;
    Ok(*slot)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Frame {
        Frame {
            header: Header {
                payload_type: PayloadType::Message,
                flags: Flags::ACK_REQUESTED | Flags::NO_BRIDGE,
                hop_limit: 8,
                destination: Destination::Node(NodeId([0xBB; 32])),
                packet_id: PacketId([7; 16]),
                source: NodeId([0xAA; 32]),
                created_at: 1_000,
                expires_at: 2_000,
            },
            payload: Bytes::from_static(b"ciphertext"),
        }
    }

    fn hex_to_bytes(s: &str) -> Bytes {
        let s = s.trim();
        let out: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect();
        Bytes::from(out)
    }

    #[test]
    fn roundtrip() {
        let frame = sample();
        let bytes = encode(&frame).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN + 10);
        assert_eq!(decode(bytes).unwrap(), frame);
    }

    #[test]
    fn roundtrip_broadcast_empty_payload() {
        let mut frame = sample();
        frame.header.destination = Destination::Broadcast;
        frame.payload = Bytes::new();
        let bytes = encode(&frame).unwrap();
        assert_eq!(bytes.len(), HEADER_LEN);
        assert_eq!(decode(bytes).unwrap(), frame);
    }

    #[test]
    fn decode_does_not_copy_payload() {
        let bytes = encode(&sample()).unwrap();
        let base = bytes.as_ptr() as usize;
        let frame = decode(bytes).unwrap();
        assert_eq!(frame.payload.as_ptr() as usize, base + HEADER_LEN);
    }

    #[test]
    fn rejects_short_header() {
        let bytes = encode(&sample()).unwrap();
        let err = decode_header(&bytes[..HEADER_LEN - 1]).unwrap_err();
        assert!(matches!(err, CodecError::Truncated { .. }));
    }

    #[test]
    fn rejects_truncated_payload() {
        let bytes = encode(&sample()).unwrap();
        let cut = bytes.slice(..bytes.len() - 1);
        assert!(matches!(
            decode(cut).unwrap_err(),
            CodecError::Truncated { .. }
        ));
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut v = encode(&sample()).unwrap().to_vec();
        v.push(0);
        assert_eq!(
            decode(Bytes::from(v)).unwrap_err(),
            CodecError::TrailingBytes(1)
        );
    }

    #[test]
    fn rejects_unknown_version() {
        let mut v = encode(&sample()).unwrap().to_vec();
        v[0] = 2;
        assert_eq!(
            decode_header(&v).unwrap_err(),
            CodecError::UnsupportedVersion(2)
        );
    }

    #[test]
    fn rejects_unknown_payload_type() {
        let mut v = encode(&sample()).unwrap().to_vec();
        v[1] = 99;
        assert_eq!(
            decode_header(&v).unwrap_err(),
            CodecError::UnknownPayloadType(99)
        );
    }

    #[test]
    fn rejects_unknown_flags() {
        let mut v = encode(&sample()).unwrap().to_vec();
        v[2] = 0x80;
        assert!(matches!(
            decode_header(&v).unwrap_err(),
            CodecError::UnknownFlags(_)
        ));
    }

    #[test]
    fn rejects_unknown_destination_kind() {
        let mut v = encode(&sample()).unwrap().to_vec();
        v[5] = 9;
        assert_eq!(
            decode_header(&v).unwrap_err(),
            CodecError::UnknownDestinationKind(9)
        );
    }

    #[test]
    fn rejects_broadcast_with_destination_bytes() {
        let mut frame = sample();
        frame.header.destination = Destination::Broadcast;
        let mut v = encode(&frame).unwrap().to_vec();
        v[54] = 1;
        assert_eq!(
            decode_header(&v).unwrap_err(),
            CodecError::DirtyBroadcastDestination
        );
    }

    #[test]
    fn rejects_oversized_declared_payload() {
        let mut v = encode(&sample()).unwrap().to_vec();
        v[102..106].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            decode_header(&v).unwrap_err(),
            CodecError::PayloadTooLarge(_)
        ));
    }

    #[test]
    fn rejects_oversized_payload_on_encode() {
        let mut frame = sample();
        frame.payload = Bytes::from(vec![0u8; MAX_PAYLOAD_LEN + 1]);
        assert!(matches!(
            encode(&frame).unwrap_err(),
            CodecError::PayloadTooLarge(_)
        ));
    }

    #[test]
    fn rejects_expiry_before_creation() {
        let mut frame = sample();
        frame.header.expires_at = frame.header.created_at - 1;
        assert_eq!(encode(&frame).unwrap_err(), CodecError::InvalidLifetime);
    }

    #[test]
    fn decrement_hop_limit_in_place() {
        let mut v = encode(&sample()).unwrap().to_vec();
        assert_eq!(decrement_hop_limit(&mut v).unwrap(), 7);
        assert_eq!(decode_slice(&v).unwrap().header.hop_limit, 7);
    }

    #[test]
    fn decrement_hop_limit_at_zero_fails_and_leaves_buffer() {
        let mut frame = sample();
        frame.header.hop_limit = 0;
        let mut v = encode(&frame).unwrap().to_vec();
        let before = v.clone();
        assert_eq!(
            decrement_hop_limit(&mut v).unwrap_err(),
            CodecError::HopLimitExhausted
        );
        assert_eq!(v, before);
    }

    #[test]
    fn decrement_hop_limit_rejects_garbage() {
        let mut v = vec![0u8; 10];
        assert!(decrement_hop_limit(&mut v).is_err());
    }

    fn expected_unicast() -> Frame {
        Frame {
            header: Header {
                payload_type: PayloadType::Message,
                flags: Flags::ACK_REQUESTED,
                hop_limit: 8,
                destination: Destination::Node(NodeId([0xBB; 32])),
                packet_id: PacketId(core::array::from_fn(|i| (i + 1) as u8)),
                source: NodeId([0xAA; 32]),
                created_at: 1_766_000_000,
                expires_at: 1_766_003_600,
            },
            payload: Bytes::from_static(b"hello eyabt"),
        }
    }

    fn expected_broadcast() -> Frame {
        Frame {
            header: Header {
                payload_type: PayloadType::Control,
                flags: Flags::NONE,
                hop_limit: 1,
                destination: Destination::Broadcast,
                packet_id: PacketId(core::array::from_fn(|i| 0x10 + i as u8)),
                source: NodeId([0xAA; 32]),
                created_at: 1_766_000_000,
                expires_at: 1_766_000_060,
            },
            payload: Bytes::new(),
        }
    }

    #[test]
    fn golden_vector_unicast_matches_python_generator() {
        let bytes = hex_to_bytes(include_str!(
            "../../../protocol/vectors/frame-v1-unicast.hex"
        ));
        assert_eq!(decode(bytes.clone()).unwrap(), expected_unicast());
        assert_eq!(encode(&expected_unicast()).unwrap(), bytes);
    }

    #[test]
    fn golden_vector_broadcast_matches_python_generator() {
        let bytes = hex_to_bytes(include_str!(
            "../../../protocol/vectors/frame-v1-broadcast.hex"
        ));
        assert_eq!(decode(bytes.clone()).unwrap(), expected_broadcast());
        assert_eq!(encode(&expected_broadcast()).unwrap(), bytes);
    }
}

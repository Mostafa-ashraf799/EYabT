// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use crate::error::CodecError;
use bytes::Bytes;
use core::fmt;
use core::ops::BitOr;

/// 256-bit node identifier (derived from the node's public key in `eyabt-core`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub [u8; NodeId::LEN]);

impl NodeId {
    pub const LEN: usize = 32;

    pub const fn from_bytes(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "NodeId({:02x}{:02x}{:02x}{:02x}..)",
            self.0[0], self.0[1], self.0[2], self.0[3]
        )
    }
}

/// 128-bit unique packet identifier (used for de-duplication).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PacketId(pub [u8; PacketId::LEN]);

impl PacketId {
    pub const LEN: usize = 16;
}

impl fmt::Debug for PacketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PacketId(")?;
        for b in &self.0 {
            write!(f, "{b:02x}")?;
        }
        write!(f, ")")
    }
}

/// What the (encrypted) payload carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PayloadType {
    Message = 1,
    File = 2,
    Stream = 3,
    ServiceRequest = 4,
    Control = 5,
}

impl TryFrom<u8> for PayloadType {
    type Error = CodecError;

    fn try_from(value: u8) -> Result<Self, CodecError> {
        match value {
            1 => Ok(Self::Message),
            2 => Ok(Self::File),
            3 => Ok(Self::Stream),
            4 => Ok(Self::ServiceRequest),
            5 => Ok(Self::Control),
            other => Err(CodecError::UnknownPayloadType(other)),
        }
    }
}

/// Where a frame is going.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    Node(NodeId),
    Broadcast,
}

/// Frame flags. Unknown bits are rejected on decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Flags(u16);

impl Flags {
    pub const NONE: Flags = Flags(0);
    /// The sender wants a delivery acknowledgement.
    pub const ACK_REQUESTED: Flags = Flags(1 << 0);
    /// Local only: bridges must not carry this frame over the internet.
    pub const NO_BRIDGE: Flags = Flags(1 << 1);
    /// May be stored until a route returns.
    pub const STORE_AND_FORWARD: Flags = Flags(1 << 2);

    const KNOWN_MASK: u16 = 0b111;

    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Parse raw bits, rejecting any bit this version does not define.
    pub fn from_bits(bits: u16) -> Result<Self, CodecError> {
        if bits & !Self::KNOWN_MASK != 0 {
            Err(CodecError::UnknownFlags(bits))
        } else {
            Ok(Self(bits))
        }
    }

    pub const fn contains(self, other: Flags) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for Flags {
    type Output = Flags;

    fn bitor(self, rhs: Flags) -> Flags {
        Flags(self.0 | rhs.0)
    }
}

/// Fixed-size frame header (everything a relay needs, nothing it should not see).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub payload_type: PayloadType,
    pub flags: Flags,
    /// Remaining hops. Relays refuse to forward at 0 and decrement otherwise.
    pub hop_limit: u8,
    pub destination: Destination,
    pub packet_id: PacketId,
    pub source: NodeId,
    /// Seconds since the Unix epoch.
    pub created_at: u64,
    /// Seconds since the Unix epoch. Must be `>= created_at`.
    pub expires_at: u64,
}

/// A header plus its (opaque, end-to-end encrypted) payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub header: Header,
    pub payload: Bytes,
}

// SPDX-License-Identifier: LicenseRef-EYabT-1.0
use thiserror::Error;

/// Why a frame could not be encoded or decoded.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CodecError {
    #[error("truncated frame: need {needed} bytes, have {have}")]
    Truncated { needed: usize, have: usize },
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("unknown payload type {0}")]
    UnknownPayloadType(u8),
    #[error("unknown destination kind {0}")]
    UnknownDestinationKind(u8),
    #[error("unknown flag bits {0:#06x}")]
    UnknownFlags(u16),
    #[error("broadcast frame has a non-zero destination field")]
    DirtyBroadcastDestination,
    #[error("payload too large: {0} bytes")]
    PayloadTooLarge(usize),
    #[error("{0} unexpected bytes after the frame")]
    TrailingBytes(usize),
    #[error("expires_at is earlier than created_at")]
    InvalidLifetime,
    #[error("hop limit exhausted")]
    HopLimitExhausted,
}

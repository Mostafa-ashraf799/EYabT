// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! EYabT wire protocol, Frame v1 (see `protocol/SPEC.md`).
//!
//! This crate knows nothing about operating systems, transports or crypto.
//! It only turns [`Frame`]s into bytes and back, rejecting anything it does
//! not fully understand.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

mod codec;
mod error;
mod frame;
mod version;

pub use codec::{
    decode, decode_header, decode_slice, decrement_hop_limit, encode, HEADER_LEN, HOP_LIMIT_OFFSET,
    MAX_PAYLOAD_LEN,
};
pub use error::CodecError;
pub use frame::{Destination, Flags, Frame, Header, NodeId, PacketId, PayloadType};
pub use version::{is_supported, PROTOCOL_VERSION};

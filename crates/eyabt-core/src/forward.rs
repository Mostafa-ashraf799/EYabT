// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Checks every relay applies before forwarding a frame.

use eyabt_proto::Header;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ForwardError {
    #[error("frame expired")]
    Expired,
    #[error("hop limit exhausted")]
    HopLimitExhausted,
}

/// Whether a relay may forward a frame with this header at time `now`.
pub fn check_forwardable(header: &Header, now: u64) -> Result<(), ForwardError> {
    if now >= header.expires_at {
        return Err(ForwardError::Expired);
    }
    if header.hop_limit == 0 {
        return Err(ForwardError::HopLimitExhausted);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use eyabt_proto::{Destination, Flags, NodeId, PacketId, PayloadType};

    fn header(hop: u8, expires: u64) -> Header {
        Header {
            payload_type: PayloadType::Message,
            flags: Flags::NONE,
            hop_limit: hop,
            destination: Destination::Broadcast,
            packet_id: PacketId([0; 16]),
            source: NodeId([1; 32]),
            created_at: 0,
            expires_at: expires,
        }
    }

    #[test]
    fn accepts_live_frame() {
        assert_eq!(check_forwardable(&header(1, 100), 99), Ok(()));
    }

    #[test]
    fn rejects_expired_and_exhausted() {
        assert_eq!(
            check_forwardable(&header(1, 100), 100),
            Err(ForwardError::Expired)
        );
        assert_eq!(
            check_forwardable(&header(0, 100), 1),
            Err(ForwardError::HopLimitExhausted)
        );
    }
}

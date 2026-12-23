// SPDX-License-Identifier: LicenseRef-EYabT-1.0

/// Which side of the bridge a frame came from or goes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Side {
    /// The local island (radio / LAN links).
    Local,
    /// The tunnel to the remote bridge.
    Tunnel,
}

impl Side {
    pub(crate) fn opposite(self) -> Side {
        match self {
            Side::Local => Side::Tunnel,
            Side::Tunnel => Side::Local,
        }
    }
}

/// Why a bridge refused to forward a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DropReason {
    /// The bridge is switched off (the default).
    Disabled,
    /// Not a well-formed frame.
    Malformed,
    /// The frame carries `NO_BRIDGE`: local only.
    LocalOnly,
    /// `expires_at` has passed.
    Expired,
    /// `hop_limit` is 0.
    HopLimit,
    /// Broadcast frames are not carried unless explicitly allowed.
    BroadcastBlocked,
    /// This packet ID was already forwarded.
    Duplicate,
    /// The destination is on the side the frame came from.
    DestinationOnSameSide,
    /// Destination unknown and forwarding unknown destinations is off.
    UnknownDestination,
    /// The bridge's rate limit is exhausted.
    RateLimited,
    /// The admission filter refused the frame (bad or missing signature).
    Unauthenticated,
    /// Too many frames needed signature checks at once (protects the CPU).
    VerifyBudget,
    /// The outgoing link refused the frame (e.g. the tunnel is down).
    SendFailed,
}

/// What happened to one frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Forwarded(Side),
    Dropped(DropReason),
    /// Nobody can take it right now: held in the mailbox.
    Stored,
    /// A node asked for its mail; this many frames were delivered.
    CheckedIn(usize),
}

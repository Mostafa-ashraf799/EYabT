// SPDX-License-Identifier: LicenseRef-EYabT-1.0

/// The protocol version this crate writes.
pub const PROTOCOL_VERSION: u8 = 1;

/// Versions this crate can read. Anything else is rejected, never guessed.
const SUPPORTED_VERSIONS: &[u8] = &[1];

/// Whether `version` can be decoded by this crate.
pub fn is_supported(version: u8) -> bool {
    SUPPORTED_VERSIONS.contains(&version)
}

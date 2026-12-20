// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Injection points so the core never touches the OS directly.

use core::sync::atomic::{AtomicU64, Ordering};

/// Source of time, in whole seconds since the Unix epoch.
pub trait Clock: Send + Sync {
    fn now_secs(&self) -> u64;
}

/// Source of cryptographically secure randomness, supplied by the platform.
///
/// Implementations MUST be backed by the OS CSPRNG (or equivalent) in production.
pub trait Rng {
    fn fill_bytes(&mut self, dest: &mut [u8]);
}

/// A clock you move by hand. For tests, simulators and deterministic replays.
#[derive(Debug, Default)]
pub struct ManualClock(AtomicU64);

impl ManualClock {
    pub const fn new(start_secs: u64) -> Self {
        Self(AtomicU64::new(start_secs))
    }

    pub fn set(&self, secs: u64) {
        self.0.store(secs, Ordering::SeqCst);
    }

    pub fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_secs(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_moves_only_when_told() {
        let c = ManualClock::new(10);
        assert_eq!(c.now_secs(), 10);
        c.advance(5);
        assert_eq!(c.now_secs(), 15);
        c.set(3);
        assert_eq!(c.now_secs(), 3);
    }
}

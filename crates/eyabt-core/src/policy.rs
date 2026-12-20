// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Policy building blocks (quotas and rate limits).

/// Token-bucket rate limiter driven by an injected clock (whole seconds).
#[derive(Debug, Clone)]
pub struct RateLimit {
    capacity: u64,
    refill_per_sec: u64,
    tokens: u64,
    last: u64,
}

impl RateLimit {
    /// `capacity` is the burst size; `refill_per_sec` tokens are added each second.
    pub fn new(capacity: u64, refill_per_sec: u64, now: u64) -> Self {
        Self {
            capacity,
            refill_per_sec,
            tokens: capacity,
            last: now,
        }
    }

    /// Take one token. Returns `false` (and takes nothing) when none are left.
    pub fn try_acquire(&mut self, now: u64) -> bool {
        let elapsed = now.saturating_sub(self.last);
        if elapsed > 0 {
            let added = elapsed.saturating_mul(self.refill_per_sec);
            self.tokens = self.tokens.saturating_add(added).min(self.capacity);
            self.last = now;
        }
        if self.tokens > 0 {
            self.tokens -= 1;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_burst_then_blocks_then_refills() {
        let mut r = RateLimit::new(3, 1, 0);
        assert!(r.try_acquire(0));
        assert!(r.try_acquire(0));
        assert!(r.try_acquire(0));
        assert!(!r.try_acquire(0));
        assert!(r.try_acquire(1));
        assert!(!r.try_acquire(1));
    }

    #[test]
    fn refill_is_capped_at_capacity() {
        let mut r = RateLimit::new(2, 10, 0);
        assert!(r.try_acquire(1_000));
        assert!(r.try_acquire(1_000));
        assert!(!r.try_acquire(1_000));
    }

    #[test]
    fn clock_going_backwards_does_not_refill() {
        let mut r = RateLimit::new(1, 1, 100);
        assert!(r.try_acquire(100));
        assert!(!r.try_acquire(50));
    }
}

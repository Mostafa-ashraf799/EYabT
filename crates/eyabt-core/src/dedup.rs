// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Bounded, time-limited memory of packet IDs already forwarded.

use eyabt_proto::PacketId;
use std::collections::{HashMap, VecDeque};

/// Remembers packet IDs so the same packet is never forwarded twice.
///
/// Both the number of entries and their lifetime are bounded, so an attacker
/// cannot grow memory without limit.
#[derive(Debug)]
pub struct DedupCache {
    capacity: usize,
    ttl_secs: u64,
    seen: HashMap<PacketId, u64>,
    order: VecDeque<(PacketId, u64)>,
}

impl DedupCache {
    pub fn new(capacity: usize, ttl_secs: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_secs,
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.seen.len()
    }

    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Whether `id` was recorded and has not expired.
    pub fn contains(&mut self, id: &PacketId, now: u64) -> bool {
        self.purge(now);
        self.seen.contains_key(id)
    }

    /// Record `id`. The oldest entry is evicted when the cache is full.
    pub fn insert(&mut self, id: PacketId, now: u64) {
        self.purge(now);
        if self.seen.contains_key(&id) {
            return;
        }
        while self.seen.len() >= self.capacity {
            if !self.pop_oldest() {
                break;
            }
        }
        self.seen.insert(id, now);
        self.order.push_back((id, now));
    }

    fn purge(&mut self, now: u64) {
        while let Some(&(_, at)) = self.order.front() {
            if now.saturating_sub(at) >= self.ttl_secs {
                self.pop_oldest();
            } else {
                break;
            }
        }
    }

    fn pop_oldest(&mut self) -> bool {
        match self.order.pop_front() {
            Some((id, at)) => {
                if self.seen.get(&id) == Some(&at) {
                    self.seen.remove(&id);
                }
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid(n: u8) -> PacketId {
        PacketId([n; 16])
    }

    #[test]
    fn remembers_until_ttl() {
        let mut c = DedupCache::new(10, 100);
        assert!(!c.contains(&pid(1), 0));
        c.insert(pid(1), 0);
        assert!(c.contains(&pid(1), 99));
        assert!(!c.contains(&pid(1), 100));
        assert!(c.is_empty());
    }

    #[test]
    fn evicts_oldest_when_full() {
        let mut c = DedupCache::new(2, 1000);
        c.insert(pid(1), 1);
        c.insert(pid(2), 2);
        c.insert(pid(3), 3);
        assert_eq!(c.len(), 2);
        assert!(!c.contains(&pid(1), 4));
        assert!(c.contains(&pid(2), 4));
        assert!(c.contains(&pid(3), 4));
    }

    #[test]
    fn reinserting_does_not_extend_or_duplicate() {
        let mut c = DedupCache::new(10, 100);
        c.insert(pid(1), 0);
        c.insert(pid(1), 50);
        assert_eq!(c.len(), 1);
        assert!(!c.contains(&pid(1), 100));
    }

    #[test]
    fn memory_stays_bounded_under_flood() {
        let mut c = DedupCache::new(64, 1_000_000);
        for i in 0..10_000u32 {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            c.insert(PacketId(id), u64::from(i));
        }
        assert_eq!(c.len(), 64);
    }
}

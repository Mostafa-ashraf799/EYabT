// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Bounded table of "which link did I last hear this node on".

use eyabt_proto::NodeId;
use std::collections::HashMap;

/// Maps a node to the link it was last heard on. Entries expire and the table
/// is size-bounded.
///
/// Eviction scans for the oldest entry (O(n) when full); fine for the sizes
/// used now, to be replaced by an indexed structure before large deployments.
#[derive(Debug)]
pub struct RouteTable<L> {
    capacity: usize,
    ttl_secs: u64,
    entries: HashMap<NodeId, (L, u64)>,
}

impl<L: Copy + PartialEq> RouteTable<L> {
    pub fn new(capacity: usize, ttl_secs: u64) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl_secs,
            entries: HashMap::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Record (or refresh) where `node` was heard.
    pub fn learn(&mut self, node: NodeId, link: L, now: u64) {
        if !self.entries.contains_key(&node) && self.entries.len() >= self.capacity {
            self.evict(now);
        }
        self.entries.insert(node, (link, now));
    }

    /// Where `node` was last heard, if the entry has not expired.
    pub fn lookup(&self, node: &NodeId, now: u64) -> Option<L> {
        let (link, at) = self.entries.get(node)?;
        if now.saturating_sub(*at) >= self.ttl_secs {
            None
        } else {
            Some(*link)
        }
    }

    fn evict(&mut self, now: u64) {
        let ttl = self.ttl_secs;
        self.entries
            .retain(|_, (_, at)| now.saturating_sub(*at) < ttl);
        if self.entries.len() < self.capacity {
            return;
        }
        let oldest = self
            .entries
            .iter()
            .min_by_key(|(_, (_, at))| *at)
            .map(|(id, _)| *id);
        if let Some(id) = oldest {
            self.entries.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Clone, Copy, PartialEq, Debug)]
    enum L {
        X,
        Y,
    }

    fn id(n: u8) -> NodeId {
        NodeId([n; 32])
    }

    #[test]
    fn learns_refreshes_and_expires() {
        let mut t = RouteTable::new(10, 100);
        assert_eq!(t.lookup(&id(1), 0), None);
        t.learn(id(1), L::X, 0);
        assert_eq!(t.lookup(&id(1), 50), Some(L::X));
        t.learn(id(1), L::Y, 60);
        assert_eq!(t.lookup(&id(1), 150), Some(L::Y));
        assert_eq!(t.lookup(&id(1), 160), None);
    }

    #[test]
    fn evicts_oldest_when_full() {
        let mut t = RouteTable::new(2, 1000);
        t.learn(id(1), L::X, 1);
        t.learn(id(2), L::X, 2);
        t.learn(id(3), L::X, 3);
        assert_eq!(t.len(), 2);
        assert_eq!(t.lookup(&id(1), 4), None);
        assert_eq!(t.lookup(&id(2), 4), Some(L::X));
        assert_eq!(t.lookup(&id(3), 4), Some(L::X));
    }

    #[test]
    fn updating_existing_does_not_evict() {
        let mut t = RouteTable::new(2, 1000);
        t.learn(id(1), L::X, 1);
        t.learn(id(2), L::X, 2);
        t.learn(id(1), L::Y, 3);
        assert_eq!(t.len(), 2);
        assert_eq!(t.lookup(&id(2), 4), Some(L::X));
    }
}

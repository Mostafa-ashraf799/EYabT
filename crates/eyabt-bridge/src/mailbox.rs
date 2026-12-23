// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Bounded, in-memory store for frames whose recipient cannot be reached yet.

use bytes::Bytes;
use eyabt_proto::{NodeId, PacketId};
use std::collections::VecDeque;

pub(crate) struct Stored {
    pub(crate) packet_id: PacketId,
    pub(crate) source: NodeId,
    pub(crate) destination: NodeId,
    pub(crate) expires_at: u64,
    pub(crate) frame: Bytes,
    /// Still has to cross the tunnel (it was down).
    pub(crate) tunnel_due: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Caps {
    pub(crate) frames: usize,
    pub(crate) bytes: usize,
    pub(crate) per_destination: usize,
    pub(crate) per_source: usize,
}

pub(crate) struct Mailbox {
    caps: Caps,
    pub(crate) entries: VecDeque<Stored>,
    bytes: usize,
}

impl Mailbox {
    pub(crate) fn new(caps: Caps) -> Self {
        Self {
            caps,
            entries: VecDeque::new(),
            bytes: 0,
        }
    }

    pub(crate) fn purge(&mut self, now: u64) {
        let bytes = &mut self.bytes;
        self.entries.retain(|e| {
            let keep = e.expires_at >= now;
            if !keep {
                *bytes -= e.frame.len();
            }
            keep
        });
    }

    /// Keep a frame if there is room. A full mailbox refuses new mail: what is
    /// already waiting is never pushed out by newcomers.
    pub(crate) fn put(&mut self, item: Stored, now: u64) -> bool {
        self.purge(now);
        if self
            .entries
            .iter()
            .any(|e| e.packet_id == item.packet_id && e.source == item.source)
        {
            return true;
        }
        if self.entries.len() >= self.caps.frames
            || self.bytes + item.frame.len() > self.caps.bytes
            || self.count(|e| e.destination == item.destination) >= self.caps.per_destination
            || self.count(|e| e.source == item.source) >= self.caps.per_source
        {
            return false;
        }
        self.bytes += item.frame.len();
        self.entries.push_back(item);
        true
    }

    fn count(&self, f: impl Fn(&Stored) -> bool) -> usize {
        self.entries.iter().filter(|e| f(e)).count()
    }

    pub(crate) fn remove_where(&mut self, f: impl Fn(&Stored) -> bool) {
        let bytes = &mut self.bytes;
        self.entries.retain(|e| {
            let gone = f(e);
            if gone {
                *bytes -= e.frame.len();
            }
            !gone
        });
    }
}

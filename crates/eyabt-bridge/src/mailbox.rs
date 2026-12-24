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
    /// Grows whenever the content changes, so it can be saved only then.
    pub(crate) version: u64,
}

impl Mailbox {
    pub(crate) fn new(caps: Caps) -> Self {
        Self {
            caps,
            entries: VecDeque::new(),
            bytes: 0,
            version: 0,
        }
    }

    pub(crate) fn purge(&mut self, now: u64) {
        self.remove_where(|e| e.expires_at < now);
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
        self.version += 1;
        true
    }

    fn count(&self, f: impl Fn(&Stored) -> bool) -> usize {
        self.entries.iter().filter(|e| f(e)).count()
    }

    pub(crate) fn remove_where(&mut self, f: impl Fn(&Stored) -> bool) {
        let bytes = &mut self.bytes;
        let before = self.entries.len();
        self.entries.retain(|e| {
            let gone = f(e);
            if gone {
                *bytes -= e.frame.len();
            }
            !gone
        });
        if self.entries.len() != before {
            self.version += 1;
        }
    }
}

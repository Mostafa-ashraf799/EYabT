// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Application messages, carried inside end-to-end encrypted frames.
//!
//! One byte of kind, then the fields. Integers are big-endian; names and
//! variable data have a length prefix, except data at the end of a message.

/// Transfer, stream or request number, chosen by the side that starts it.
pub type Id = [u8; 16];

pub(crate) const MAX_NAME: usize = 255;
pub(crate) const MAX_SERVICES: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Msg {
    FileOffer {
        id: Id,
        size: u64,
        hash: [u8; 32],
        name: String,
    },
    FileAccept {
        id: Id,
    },
    /// Everything up to `received` has arrived.
    FileAck {
        id: Id,
        received: u64,
    },
    FileChunk {
        id: Id,
        offset: u64,
        data: Vec<u8>,
    },
    /// The receiver is finished; `ok` means the content matched.
    FileDone {
        id: Id,
        ok: bool,
    },
    /// Either side gives up (also: the offer was refused).
    FileCancel {
        id: Id,
    },
    StreamOpen {
        id: Id,
        name: String,
    },
    StreamAccept {
        id: Id,
    },
    StreamData {
        id: Id,
        seq: u32,
        data: Vec<u8>,
    },
    /// Either side ends the stream (also: it was refused).
    StreamClose {
        id: Id,
    },
    Subscribe {
        topic: String,
    },
    Unsubscribe {
        topic: String,
    },
    Publish {
        topic: String,
        data: Vec<u8>,
    },
    /// "Which services do you offer?" May be broadcast.
    Query,
    Services {
        names: Vec<String>,
    },
    Request {
        id: Id,
        service: String,
        body: Vec<u8>,
    },
    /// One piece of the answer to request `id`.
    Response {
        id: Id,
        status: u16,
        total: u32,
        offset: u32,
        data: Vec<u8>,
    },
}

fn put_name(out: &mut Vec<u8>, name: &str) {
    let mut end = name.len().min(MAX_NAME);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    out.push(end as u8);
    out.extend_from_slice(&name.as_bytes()[..end]);
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*head)
    }
    fn byte(&mut self) -> Option<u8> {
        self.array::<1>().map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }
    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }
    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }
    fn name(&mut self) -> Option<String> {
        let len = usize::from(self.byte()?);
        let (head, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        String::from_utf8(head.to_vec()).ok()
    }
    fn rest(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0).to_vec()
    }
}

impl Msg {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut o = Vec::new();
        match self {
            Msg::FileOffer {
                id,
                size,
                hash,
                name,
            } => {
                o.push(1);
                o.extend_from_slice(id);
                o.extend_from_slice(&size.to_be_bytes());
                o.extend_from_slice(hash);
                put_name(&mut o, name);
            }
            Msg::FileAccept { id } => {
                o.push(2);
                o.extend_from_slice(id);
            }
            Msg::FileAck { id, received } => {
                o.push(3);
                o.extend_from_slice(id);
                o.extend_from_slice(&received.to_be_bytes());
            }
            Msg::FileChunk { id, offset, data } => {
                o.push(4);
                o.extend_from_slice(id);
                o.extend_from_slice(&offset.to_be_bytes());
                o.extend_from_slice(data);
            }
            Msg::FileDone { id, ok } => {
                o.push(5);
                o.extend_from_slice(id);
                o.push(u8::from(*ok));
            }
            Msg::FileCancel { id } => {
                o.push(6);
                o.extend_from_slice(id);
            }
            Msg::StreamOpen { id, name } => {
                o.push(7);
                o.extend_from_slice(id);
                put_name(&mut o, name);
            }
            Msg::StreamAccept { id } => {
                o.push(8);
                o.extend_from_slice(id);
            }
            Msg::StreamData { id, seq, data } => {
                o.push(9);
                o.extend_from_slice(id);
                o.extend_from_slice(&seq.to_be_bytes());
                o.extend_from_slice(data);
            }
            Msg::StreamClose { id } => {
                o.push(10);
                o.extend_from_slice(id);
            }
            Msg::Subscribe { topic } => {
                o.push(11);
                put_name(&mut o, topic);
            }
            Msg::Unsubscribe { topic } => {
                o.push(12);
                put_name(&mut o, topic);
            }
            Msg::Publish { topic, data } => {
                o.push(13);
                put_name(&mut o, topic);
                o.extend_from_slice(data);
            }
            Msg::Query => o.push(14),
            Msg::Services { names } => {
                o.push(15);
                let count = names.len().min(MAX_SERVICES);
                o.push(count as u8);
                names.iter().take(count).for_each(|n| put_name(&mut o, n));
            }
            Msg::Request { id, service, body } => {
                o.push(16);
                o.extend_from_slice(id);
                put_name(&mut o, service);
                o.extend_from_slice(body);
            }
            Msg::Response {
                id,
                status,
                total,
                offset,
                data,
            } => {
                o.push(17);
                o.extend_from_slice(id);
                o.extend_from_slice(&status.to_be_bytes());
                o.extend_from_slice(&total.to_be_bytes());
                o.extend_from_slice(&offset.to_be_bytes());
                o.extend_from_slice(data);
            }
        }
        o
    }

    pub(crate) fn decode(bytes: &[u8]) -> Option<Msg> {
        let mut r = Reader(bytes);
        let msg = match r.byte()? {
            1 => Msg::FileOffer {
                id: r.array()?,
                size: r.u64()?,
                hash: r.array()?,
                name: r.name()?,
            },
            2 => Msg::FileAccept { id: r.array()? },
            3 => Msg::FileAck {
                id: r.array()?,
                received: r.u64()?,
            },
            4 => Msg::FileChunk {
                id: r.array()?,
                offset: r.u64()?,
                data: r.rest(),
            },
            5 => Msg::FileDone {
                id: r.array()?,
                ok: r.byte()? == 1,
            },
            6 => Msg::FileCancel { id: r.array()? },
            7 => Msg::StreamOpen {
                id: r.array()?,
                name: r.name()?,
            },
            8 => Msg::StreamAccept { id: r.array()? },
            9 => Msg::StreamData {
                id: r.array()?,
                seq: r.u32()?,
                data: r.rest(),
            },
            10 => Msg::StreamClose { id: r.array()? },
            11 => Msg::Subscribe { topic: r.name()? },
            12 => Msg::Unsubscribe { topic: r.name()? },
            13 => Msg::Publish {
                topic: r.name()?,
                data: r.rest(),
            },
            14 => Msg::Query,
            15 => {
                let count = usize::from(r.byte()?);
                if count > MAX_SERVICES {
                    return None;
                }
                Msg::Services {
                    names: (0..count).map(|_| r.name()).collect::<Option<_>>()?,
                }
            }
            16 => Msg::Request {
                id: r.array()?,
                service: r.name()?,
                body: r.rest(),
            },
            17 => Msg::Response {
                id: r.array()?,
                status: r.u16()?,
                total: r.u32()?,
                offset: r.u32()?,
                data: r.rest(),
            },
            _ => return None,
        };
        r.0.is_empty().then_some(msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_survives_garbage() {
        let all = [
            Msg::FileOffer {
                id: [1; 16],
                size: 9,
                hash: [2; 32],
                name: "صورة.jpg".into(),
            },
            Msg::Query,
            Msg::Services {
                names: vec!["a".into(), "b".into()],
            },
            Msg::Response {
                id: [3; 16],
                status: 200,
                total: 2,
                offset: 0,
                data: vec![4, 5],
            },
            Msg::Publish {
                topic: "t".into(),
                data: vec![],
            },
        ];
        for m in all {
            let bytes = m.encode();
            assert_eq!(Msg::decode(&bytes), Some(m));
            for cut in 0..bytes.len() {
                let _ = Msg::decode(&bytes[..cut]);
            }
        }
        let mut seed = 7u32;
        for len in 0..5_000usize {
            let junk: Vec<u8> = (0..len % 90)
                .map(|_| {
                    seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                    (seed >> 16) as u8
                })
                .collect();
            let _ = Msg::decode(&junk);
        }
    }
}

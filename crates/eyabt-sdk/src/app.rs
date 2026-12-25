// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The application API: messages, files, streams, topics, services and the
//! gateway, all on one [`NodeClient`].
//!
//! Call [`Eyabt::poll`] often (every few milliseconds): it receives, sends at a
//! pace the bridge accepts, and returns what happened.
//!
//! Consent is explicit: a file or stream starts only after you accept it, a
//! service answers only if you registered it, and the gateway is off until you
//! turn it on for named users.

use crate::gateway::{self, Gateway, GatewayPolicy, Page, GATEWAY_SERVICE};
use crate::wire::{Id, Msg, MAX_NAME, MAX_SERVICES};
use crate::{MessageId, NodeClient, NodeId, OsRng, Received};
use eyabt_core::Rng;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Response status when the service does not exist.
pub const STATUS_NO_SERVICE: u16 = 1;
/// Response status when the request was refused.
pub const STATUS_DENIED: u16 = 2;
/// Response status when the service could not do it.
pub const STATUS_FAILED: u16 = 3;

/// Largest request body, stream write piece and file chunk.
const MAX_BODY: usize = 32 * 1024;
const CHUNK: usize = 48 * 1024;
/// Largest response body.
pub const MAX_RESPONSE: usize = 4 * 1024 * 1024;
/// Unacknowledged file bytes in flight.
const WINDOW: u64 = 12 * CHUNK as u64;
const ACK_EVERY: u32 = 4;
const REWIND_AFTER: Duration = Duration::from_secs(3);
const STALLED: Duration = Duration::from_secs(60);
const OFFER_LIFETIME: Duration = Duration::from_secs(300);
/// Frames per second we send, below the bridge's 40 per link.
const SEND_EVERY: Duration = Duration::from_millis(30);
const SEND_BURST: u32 = 16;
const MAX_OUTBOX: usize = 512;
/// A message still unsent after this long is dropped: its peer never agreed
/// keys with us, and it must not hold a place in the queue for ever.
const UNSENT_LIFETIME: Duration = Duration::from_secs(60);
const MAX_OFFERS: usize = 16;
const MAX_OFFERS_PER_PEER: usize = 4;
const MAX_ACTIVE_FILES: usize = 4;
const MAX_STREAMS: usize = 16;
const MAX_SUBSCRIPTIONS: usize = 64;
const MAX_OPEN_REQUESTS: usize = 128;
const MAX_FETCHES: usize = 4;

/// Something that happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Message(Received),
    Delivered {
        to: NodeId,
        id: MessageId,
    },
    /// Answer with [`Eyabt::accept_file`] or [`Eyabt::reject_file`].
    FileOffered {
        from: NodeId,
        id: Id,
        name: String,
        size: u64,
    },
    FileReceived {
        from: NodeId,
        id: Id,
        path: PathBuf,
    },
    FileSent {
        to: NodeId,
        id: Id,
    },
    FileFailed {
        peer: NodeId,
        id: Id,
        why: String,
    },
    /// Answer with [`Eyabt::accept_stream`] or [`Eyabt::close_stream`].
    StreamOffered {
        from: NodeId,
        id: Id,
        name: String,
    },
    /// The other side accepted our stream: write away.
    StreamOpened {
        peer: NodeId,
        id: Id,
    },
    StreamData {
        from: NodeId,
        id: Id,
        data: Vec<u8>,
    },
    StreamClosed {
        peer: NodeId,
        id: Id,
    },
    Subscribed {
        from: NodeId,
        topic: String,
    },
    Published {
        from: NodeId,
        topic: String,
        data: Vec<u8>,
    },
    Services {
        from: NodeId,
        names: Vec<String>,
    },
    /// Answer with [`Eyabt::respond`].
    Request {
        from: NodeId,
        id: Id,
        service: String,
        body: Vec<u8>,
    },
    Response {
        from: NodeId,
        id: Id,
        status: u16,
        body: Vec<u8>,
    },
    RequestFailed {
        to: NodeId,
        id: Id,
    },
    /// Our gateway served (or failed to serve) a user.
    GatewayUsed {
        user: NodeId,
        url: String,
        status: u16,
        bytes: u64,
    },
}

/// A snapshot for status screens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkStatus {
    pub connected: bool,
    pub node: NodeId,
    pub bridge: Option<NodeId>,
    pub rejected_frames: u64,
    pub queued: usize,
    pub gateway_on: bool,
    pub gateway_bytes: u64,
}

struct FileOut {
    file: File,
    size: u64,
    accepted: bool,
    sent: u64,
    acked: u64,
    progress: Instant,
}

enum FileIn {
    Offered {
        name: String,
        size: u64,
        hash: [u8; 32],
        at: Instant,
    },
    Receiving(Box<Receiving>),
}

struct Receiving {
    file: File,
    path: PathBuf,
    size: u64,
    hash: [u8; 32],
    hasher: Sha256,
    received: u64,
    unacked: u32,
    last_ack: Instant,
    progress: Instant,
}

struct Stream {
    /// We opened it, so we write.
    ours: bool,
    accepted: bool,
    seq: u32,
}

struct Asked {
    to: NodeId,
    status: u16,
    body: Vec<u8>,
    deadline: Instant,
}

struct Fetched {
    user: NodeId,
    id: Id,
    url: String,
    result: io::Result<Page>,
}

struct Unsent {
    to: NodeId,
    bytes: Vec<u8>,
    queued: Instant,
}

type Key = (NodeId, Id);

/// An application's handle on the network.
pub struct Eyabt {
    node: NodeClient,
    outbox: VecDeque<Unsent>,
    next_send: Instant,
    files_out: HashMap<Key, FileOut>,
    files_in: HashMap<Key, FileIn>,
    /// Largest file we let anyone offer.
    pub max_file_size: u64,
    streams: HashMap<Key, Stream>,
    subscribers: HashMap<String, HashSet<NodeId>>,
    subscribed: HashSet<(NodeId, String)>,
    services: BTreeSet<String>,
    asked: HashMap<Id, Asked>,
    to_answer: HashMap<Key, Instant>,
    queried: Option<Instant>,
    answered_query: HashMap<NodeId, Instant>,
    gateway: Option<Gateway>,
    fetching: usize,
    fetched_tx: mpsc::Sender<Fetched>,
    fetched_rx: mpsc::Receiver<Fetched>,
    events: Vec<Event>,
}

fn new_id() -> Id {
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    id
}

fn invalid(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why.to_string())
}

fn unknown() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "no such transfer, stream or request",
    )
}

/// Keep only a harmless final component of a name chosen by someone else.
fn safe_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or("");
    let clean: String = last
        .chars()
        .filter(|c| {
            !c.is_control()
                && !"<>:\"|?*".contains(*c)
                // Marks that reorder text can disguise an extension.
                && !matches!(*c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect();
    let mut clean = clean
        .trim_start_matches(['.', ' ', '-'])
        .trim_end()
        .to_string();
    while clean.len() > 150 {
        clean.pop();
    }
    if clean.is_empty() {
        "file".to_string()
    } else {
        clean
    }
}

/// Create a file in `dir` that did not exist before.
fn create_unused(dir: &Path, name: &str) -> io::Result<(File, PathBuf)> {
    for n in 0..1000 {
        let path = if n == 0 {
            dir.join(name)
        } else {
            dir.join(format!("{n}-{name}"))
        };
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((file, path)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("too many files with this name"))
}

impl Eyabt {
    pub fn new(node: NodeClient) -> Self {
        let (fetched_tx, fetched_rx) = mpsc::channel();
        Self {
            node,
            outbox: VecDeque::new(),
            next_send: Instant::now(),
            files_out: HashMap::new(),
            files_in: HashMap::new(),
            max_file_size: 100 * 1024 * 1024,
            streams: HashMap::new(),
            subscribers: HashMap::new(),
            subscribed: HashSet::new(),
            services: BTreeSet::new(),
            asked: HashMap::new(),
            to_answer: HashMap::new(),
            queried: None,
            answered_query: HashMap::new(),
            gateway: None,
            fetching: 0,
            fetched_tx,
            fetched_rx,
            events: Vec::new(),
        }
    }

    pub fn id(&self) -> NodeId {
        self.node.id()
    }

    pub fn node(&self) -> &NodeClient {
        &self.node
    }

    pub fn network_status(&self) -> NetworkStatus {
        NetworkStatus {
            connected: self.node.is_open(),
            node: self.node.id(),
            bridge: self.node.bridge_id(),
            rejected_frames: self.node.rejected(),
            queued: self.outbox.len(),
            gateway_on: self.gateway.is_some(),
            gateway_bytes: self.gateway.as_ref().map_or(0, |g| g.used),
        }
    }

    /// Send a text, with a delivery receipt and offline mail as usual.
    pub fn send_message(&self, to: NodeId, text: &str) -> io::Result<MessageId> {
        self.node.send_text(to, text)
    }

    fn queue(&mut self, to: NodeId, msg: &Msg) -> io::Result<()> {
        if to == self.node.id() {
            return Err(invalid("cannot send to ourselves"));
        }
        if self.outbox.len() >= MAX_OUTBOX {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "too much waiting to be sent; poll and try again",
            ));
        }
        self.outbox.push_back(Unsent {
            to,
            bytes: msg.encode(),
            queued: Instant::now(),
        });
        Ok(())
    }

    // ---- files ---------------------------------------------------------

    /// Offer a file. It is sent once the other side accepts.
    pub fn send_file(&mut self, to: NodeId, path: &Path) -> io::Result<Id> {
        let mut file = File::open(path)?;
        if !file.metadata()?.is_file() {
            return Err(invalid("not a regular file"));
        }
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; CHUNK];
        let mut size = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            size += n as u64;
        }
        let name = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let id = new_id();
        let offer = Msg::FileOffer {
            id,
            size,
            hash: hasher.finalize().into(),
            name: safe_name(&name),
        };
        self.queue(to, &offer)?;
        self.files_out.insert(
            (to, id),
            FileOut {
                file,
                size,
                accepted: false,
                sent: 0,
                acked: 0,
                progress: Instant::now(),
            },
        );
        Ok(id)
    }

    /// Receive an offered file into `dir`. Never overwrites: a taken name gets
    /// a number in front.
    pub fn accept_file(&mut self, from: NodeId, id: Id, dir: &Path) -> io::Result<PathBuf> {
        let active = self
            .files_in
            .values()
            .filter(|f| matches!(f, FileIn::Receiving(_)))
            .count();
        if active >= MAX_ACTIVE_FILES {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "too many transfers at once",
            ));
        }
        let Some(FileIn::Offered {
            name, size, hash, ..
        }) = self.files_in.get(&(from, id))
        else {
            return Err(unknown());
        };
        let (size, hash) = (*size, *hash);
        std::fs::create_dir_all(dir)?;
        let (file, path) = create_unused(dir, &safe_name(name))?;
        let now = Instant::now();
        let receiving = Receiving {
            file,
            path: path.clone(),
            size,
            hash,
            hasher: Sha256::new(),
            received: 0,
            unacked: 0,
            last_ack: now,
            progress: now,
        };
        self.files_in
            .insert((from, id), FileIn::Receiving(Box::new(receiving)));
        self.queue(from, &Msg::FileAccept { id })?;
        if size == 0 {
            self.finish_incoming((from, id))?;
        }
        Ok(path)
    }

    pub fn reject_file(&mut self, from: NodeId, id: Id) -> io::Result<()> {
        self.files_in.remove(&(from, id)).ok_or_else(unknown)?;
        self.queue(from, &Msg::FileCancel { id })
    }

    fn drop_incoming(&mut self, key: Key) {
        if let Some(FileIn::Receiving(r)) = self.files_in.remove(&key) {
            let _ = std::fs::remove_file(&r.path);
        }
    }

    fn finish_incoming(&mut self, key: Key) -> io::Result<()> {
        let Some(FileIn::Receiving(r)) = self.files_in.remove(&key) else {
            return Ok(());
        };
        let (from, id) = key;
        let ok = <[u8; 32]>::from(r.hasher.finalize()) == r.hash;
        if ok {
            self.events.push(Event::FileReceived {
                from,
                id,
                path: r.path,
            });
        } else {
            let _ = std::fs::remove_file(&r.path);
            self.events.push(Event::FileFailed {
                peer: from,
                id,
                why: "the content did not match".into(),
            });
        }
        self.queue(from, &Msg::FileDone { id, ok })
    }

    fn on_chunk(&mut self, key: Key, offset: u64, data: &[u8]) -> io::Result<()> {
        let Some(FileIn::Receiving(r)) = self.files_in.get_mut(&key) else {
            return Ok(());
        };
        let (from, id) = key;
        let fits = (data.len() as u64) <= r.size - r.received;
        if offset != r.received || !fits || data.is_empty() {
            // Something got lost: say where we are, not too often.
            if r.last_ack.elapsed() >= Duration::from_secs(1) {
                r.last_ack = Instant::now();
                let received = r.received;
                self.queue(from, &Msg::FileAck { id, received })?;
            }
            return Ok(());
        }
        if let Err(e) = r.file.write_all(data) {
            let why = format!("cannot write: {e}");
            self.drop_incoming(key);
            self.events.push(Event::FileFailed {
                peer: from,
                id,
                why,
            });
            return self.queue(from, &Msg::FileCancel { id });
        }
        r.hasher.update(data);
        r.received += data.len() as u64;
        r.progress = Instant::now();
        r.unacked += 1;
        if r.received == r.size {
            return self.finish_incoming(key);
        }
        if r.unacked >= ACK_EVERY {
            r.unacked = 0;
            r.last_ack = Instant::now();
            let received = r.received;
            self.queue(from, &Msg::FileAck { id, received })?;
        }
        Ok(())
    }

    /// The next piece of some outgoing file that has room in its window.
    fn next_chunk(&mut self) -> Option<(NodeId, Vec<u8>)> {
        let mut failed = None;
        let mut out = None;
        for (&(to, id), f) in &mut self.files_out {
            if !f.accepted || f.sent >= f.size || f.sent - f.acked >= WINDOW {
                continue;
            }
            let want = CHUNK.min((f.size - f.sent) as usize);
            let mut data = vec![0u8; want];
            let read = f
                .file
                .seek(SeekFrom::Start(f.sent))
                .and_then(|_| f.file.read_exact(&mut data));
            if read.is_err() {
                failed = Some((to, id));
                break;
            }
            let offset = f.sent;
            f.sent += want as u64;
            out = Some((to, Msg::FileChunk { id, offset, data }.encode()));
            break;
        }
        if let Some((peer, id)) = failed {
            self.files_out.remove(&(peer, id));
            self.events.push(Event::FileFailed {
                peer,
                id,
                why: "the file changed or cannot be read".into(),
            });
            let _ = self.queue(peer, &Msg::FileCancel { id });
        }
        out
    }

    // ---- streams -------------------------------------------------------

    /// Offer a one-way live stream to `to`.
    pub fn open_stream(&mut self, to: NodeId, name: &str) -> io::Result<Id> {
        if self.streams.len() >= MAX_STREAMS {
            return Err(invalid("too many streams"));
        }
        let id = new_id();
        self.queue(
            to,
            &Msg::StreamOpen {
                id,
                name: name.to_string(),
            },
        )?;
        self.streams.insert(
            (to, id),
            Stream {
                ours: true,
                accepted: false,
                seq: 0,
            },
        );
        Ok(id)
    }

    pub fn accept_stream(&mut self, from: NodeId, id: Id) -> io::Result<()> {
        let stream = self.streams.get_mut(&(from, id)).ok_or_else(unknown)?;
        if stream.ours || stream.accepted {
            return Err(unknown());
        }
        stream.accepted = true;
        self.queue(from, &Msg::StreamAccept { id })
    }

    /// Send on a stream we opened and the other side accepted. Returns
    /// `WouldBlock` when the network is behind.
    pub fn stream_write(&mut self, to: NodeId, id: Id, data: &[u8]) -> io::Result<()> {
        match self.streams.get(&(to, id)) {
            Some(s) if s.ours && s.accepted => {}
            _ => return Err(unknown()),
        }
        if self.outbox.len() + data.len().div_ceil(MAX_BODY) > MAX_OUTBOX {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "the stream is backed up",
            ));
        }
        for piece in data.chunks(MAX_BODY) {
            let Some(s) = self.streams.get_mut(&(to, id)) else {
                break;
            };
            let seq = s.seq;
            s.seq = s.seq.wrapping_add(1);
            self.queue(
                to,
                &Msg::StreamData {
                    id,
                    seq,
                    data: piece.to_vec(),
                },
            )?;
        }
        Ok(())
    }

    pub fn close_stream(&mut self, peer: NodeId, id: Id) -> io::Result<()> {
        self.streams.remove(&(peer, id)).ok_or_else(unknown)?;
        self.queue(peer, &Msg::StreamClose { id })
    }

    // ---- topics --------------------------------------------------------

    /// Ask `publisher` to send us what it publishes on `topic`.
    pub fn subscribe(&mut self, publisher: NodeId, topic: &str) -> io::Result<()> {
        if self.subscribed.len() >= MAX_SUBSCRIPTIONS || topic.len() > MAX_NAME {
            return Err(invalid("too many subscriptions, or the topic is too long"));
        }
        self.queue(
            publisher,
            &Msg::Subscribe {
                topic: topic.into(),
            },
        )?;
        self.subscribed.insert((publisher, topic.to_string()));
        Ok(())
    }

    pub fn unsubscribe(&mut self, publisher: NodeId, topic: &str) -> io::Result<()> {
        self.subscribed.remove(&(publisher, topic.to_string()));
        self.queue(
            publisher,
            &Msg::Unsubscribe {
                topic: topic.into(),
            },
        )
    }

    /// Send to everyone subscribed to `topic`; returns how many.
    pub fn publish(&mut self, topic: &str, data: &[u8]) -> io::Result<usize> {
        if data.len() > MAX_BODY {
            return Err(invalid("too large to publish"));
        }
        let to: Vec<NodeId> = self
            .subscribers
            .get(topic)
            .map(|s| s.iter().copied().collect())
            .unwrap_or_default();
        for peer in &to {
            self.queue(
                *peer,
                &Msg::Publish {
                    topic: topic.into(),
                    data: data.to_vec(),
                },
            )?;
        }
        Ok(to.len())
    }

    // ---- services ------------------------------------------------------

    /// Announce and answer requests for `name`.
    pub fn register_service(&mut self, name: &str) -> io::Result<()> {
        if name.is_empty()
            || name.len() > MAX_NAME
            || name == GATEWAY_SERVICE
            || self.services.len() >= MAX_SERVICES - 1
        {
            return Err(invalid("bad service name, or too many services"));
        }
        self.services.insert(name.to_string());
        Ok(())
    }

    pub fn unregister_service(&mut self, name: &str) {
        self.services.remove(name);
    }

    /// Ask one node, or (with `None`) everyone behind our bridge, what they offer.
    pub fn discover_services(&mut self, peer: Option<NodeId>) -> io::Result<()> {
        self.queried = Some(Instant::now());
        match peer {
            Some(peer) => self.queue(peer, &Msg::Query),
            None => self.node.broadcast_data(&Msg::Query.encode()),
        }
    }

    pub fn request(&mut self, to: NodeId, service: &str, body: &[u8]) -> io::Result<Id> {
        if body.len() > MAX_BODY || service.len() > MAX_NAME {
            return Err(invalid("the request is too large"));
        }
        if self.asked.len() >= MAX_OPEN_REQUESTS {
            return Err(invalid("too many requests waiting"));
        }
        let id = new_id();
        self.queue(
            to,
            &Msg::Request {
                id,
                service: service.into(),
                body: body.to_vec(),
            },
        )?;
        self.asked.insert(
            id,
            Asked {
                to,
                status: 0,
                body: Vec::new(),
                deadline: Instant::now() + STALLED,
            },
        );
        Ok(id)
    }

    /// Answer an [`Event::Request`], once. Status 0 or an HTTP-like code of
    /// your own; 1 to 3 have the meanings of the `STATUS_` constants.
    pub fn respond(&mut self, to: NodeId, id: Id, status: u16, body: &[u8]) -> io::Result<()> {
        if body.len() > MAX_RESPONSE {
            return Err(invalid("the response is too large"));
        }
        if self.outbox.len() + body.len() / CHUNK + 1 > MAX_OUTBOX {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "too much waiting to be sent",
            ));
        }
        self.to_answer.remove(&(to, id)).ok_or_else(unknown)?;
        self.answer(to, id, status, body)
    }

    fn answer(&mut self, to: NodeId, id: Id, status: u16, body: &[u8]) -> io::Result<()> {
        let total = body.len() as u32;
        let mut offset = 0usize;
        loop {
            let end = body.len().min(offset + CHUNK);
            self.queue(
                to,
                &Msg::Response {
                    id,
                    status,
                    total,
                    offset: offset as u32,
                    data: body[offset..end].to_vec(),
                },
            )?;
            offset = end;
            if offset >= body.len() {
                return Ok(());
            }
        }
    }

    // ---- gateway -------------------------------------------------------

    /// Turn the web gateway on for the users and hosts in `policy`.
    pub fn enable_gateway(&mut self, policy: GatewayPolicy) {
        self.gateway = Some(Gateway::new(policy));
    }

    pub fn disable_gateway(&mut self) {
        self.gateway = None;
    }

    /// Ask `gateway` to GET `url`. The answer is an [`Event::Response`] whose
    /// status is the HTTP status and whose body is split by [`split_page`].
    pub fn request_gateway(&mut self, gateway: NodeId, url: &str) -> io::Result<Id> {
        self.request(gateway, GATEWAY_SERVICE, url.as_bytes())
    }

    fn serve_gateway(&mut self, user: NodeId, id: Id, body: &[u8]) -> io::Result<()> {
        let url = String::from_utf8_lossy(body).into_owned();
        let Some(gateway) = self.gateway.as_mut() else {
            return self.answer(user, id, STATUS_NO_SERVICE, b"");
        };
        let checked = if self.fetching >= MAX_FETCHES {
            Err("the gateway is busy")
        } else {
            gateway.admit(user, &url)
        };
        let target = match checked {
            Ok(target) => target,
            Err(why) => {
                self.events.push(Event::GatewayUsed {
                    user,
                    url,
                    status: STATUS_DENIED,
                    bytes: 0,
                });
                return self.answer(user, id, STATUS_DENIED, why.as_bytes());
            }
        };
        let max = gateway.policy.max_response.min(MAX_RESPONSE - 256);
        let private = gateway.policy.allow_private;
        let done = self.fetched_tx.clone();
        self.fetching += 1;
        std::thread::spawn(move || {
            let result = gateway::fetch(&target, max, private);
            let _ = done.send(Fetched {
                user,
                id,
                url,
                result,
            });
        });
        Ok(())
    }

    fn finish_fetches(&mut self) -> io::Result<()> {
        while let Ok(f) = self.fetched_rx.try_recv() {
            self.fetching = self.fetching.saturating_sub(1);
            // Turned off while fetching: hand nothing over.
            let Some(gateway) = self.gateway.as_mut() else {
                self.answer(f.user, f.id, STATUS_NO_SERVICE, b"")?;
                continue;
            };
            let (status, body) = match f.result {
                Ok(page) => {
                    gateway.used = gateway.used.saturating_add(page.body.len() as u64);
                    let mut body = page.kind.into_bytes();
                    body.push(b'\n');
                    body.extend_from_slice(&page.body);
                    (page.status, body)
                }
                Err(e) => (STATUS_FAILED, e.to_string().into_bytes()),
            };
            self.events.push(Event::GatewayUsed {
                user: f.user,
                url: f.url,
                status,
                bytes: body.len() as u64,
            });
            self.answer(f.user, f.id, status, &body)?;
        }
        Ok(())
    }

    // ---- receiving -----------------------------------------------------

    fn offered_services(&self, to: NodeId) -> Vec<String> {
        let mut names: Vec<String> = self.services.iter().cloned().collect();
        if self
            .gateway
            .as_ref()
            .is_some_and(|g| g.policy.users.contains(&to))
        {
            names.push(GATEWAY_SERVICE.to_string());
        }
        names
    }

    fn handle(&mut self, from: NodeId, private: bool, msg: Msg) -> io::Result<()> {
        // Only the service question may be a broadcast.
        if !private && msg != Msg::Query {
            return Ok(());
        }
        match msg {
            Msg::FileOffer {
                id,
                size,
                hash,
                name,
            } => {
                let offers = |peer: Option<NodeId>| {
                    self.files_in
                        .iter()
                        .filter(|((p, _), f)| {
                            matches!(f, FileIn::Offered { .. }) && peer.is_none_or(|x| x == *p)
                        })
                        .count()
                };
                if self.files_in.contains_key(&(from, id)) {
                    return Ok(());
                }
                if size > self.max_file_size
                    || offers(None) >= MAX_OFFERS
                    || offers(Some(from)) >= MAX_OFFERS_PER_PEER
                {
                    return self.queue(from, &Msg::FileCancel { id });
                }
                let name = safe_name(&name);
                self.files_in.insert(
                    (from, id),
                    FileIn::Offered {
                        name: name.clone(),
                        size,
                        hash,
                        at: Instant::now(),
                    },
                );
                self.events.push(Event::FileOffered {
                    from,
                    id,
                    name,
                    size,
                });
            }
            Msg::FileAccept { id } => {
                if let Some(f) = self.files_out.get_mut(&(from, id)) {
                    f.accepted = true;
                    f.progress = Instant::now();
                }
            }
            Msg::FileAck { id, received } => {
                if let Some(f) = self.files_out.get_mut(&(from, id)) {
                    if received > f.acked && received <= f.size {
                        f.acked = received;
                        f.sent = f.sent.max(received);
                        f.progress = Instant::now();
                    }
                }
            }
            Msg::FileChunk { id, offset, data } => self.on_chunk((from, id), offset, &data)?,
            Msg::FileDone { id, ok } => {
                if self.files_out.remove(&(from, id)).is_some() {
                    self.events.push(if ok {
                        Event::FileSent { to: from, id }
                    } else {
                        Event::FileFailed {
                            peer: from,
                            id,
                            why: "the content did not match".into(),
                        }
                    });
                }
            }
            Msg::FileCancel { id } => {
                let ours = self.files_out.remove(&(from, id)).is_some();
                let theirs = self.files_in.contains_key(&(from, id));
                self.drop_incoming((from, id));
                if ours || theirs {
                    self.events.push(Event::FileFailed {
                        peer: from,
                        id,
                        why: "refused or cancelled by the other side".into(),
                    });
                }
            }
            Msg::StreamOpen { id, name } => {
                if self.streams.contains_key(&(from, id)) {
                    return Ok(());
                }
                let from_them = self.streams.keys().filter(|(p, _)| *p == from).count();
                if self.streams.len() >= MAX_STREAMS || from_them >= 4 {
                    return self.queue(from, &Msg::StreamClose { id });
                }
                self.streams.insert(
                    (from, id),
                    Stream {
                        ours: false,
                        accepted: false,
                        seq: 0,
                    },
                );
                self.events.push(Event::StreamOffered { from, id, name });
            }
            Msg::StreamAccept { id } => {
                if let Some(s) = self.streams.get_mut(&(from, id)) {
                    if s.ours && !s.accepted {
                        s.accepted = true;
                        self.events.push(Event::StreamOpened { peer: from, id });
                    }
                }
            }
            Msg::StreamData { id, seq, data } => {
                if let Some(s) = self.streams.get_mut(&(from, id)) {
                    // Live data: gaps are skipped, old pieces dropped.
                    if !s.ours && s.accepted && seq >= s.seq {
                        s.seq = seq.saturating_add(1);
                        self.events.push(Event::StreamData { from, id, data });
                    }
                }
            }
            Msg::StreamClose { id } => {
                if self.streams.remove(&(from, id)).is_some() {
                    self.events.push(Event::StreamClosed { peer: from, id });
                }
            }
            Msg::Subscribe { topic } => {
                let total: usize = self.subscribers.values().map(HashSet::len).sum();
                if total < MAX_SUBSCRIPTIONS
                    && self
                        .subscribers
                        .entry(topic.clone())
                        .or_default()
                        .insert(from)
                {
                    self.events.push(Event::Subscribed { from, topic });
                }
            }
            Msg::Unsubscribe { topic } => {
                if let Some(set) = self.subscribers.get_mut(&topic) {
                    set.remove(&from);
                    if set.is_empty() {
                        self.subscribers.remove(&topic);
                    }
                }
            }
            Msg::Publish { topic, data } => {
                if self.subscribed.contains(&(from, topic.clone())) {
                    self.events.push(Event::Published { from, topic, data });
                }
            }
            Msg::Query => {
                let names = self.offered_services(from);
                let recently = self
                    .answered_query
                    .get(&from)
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(2));
                if from != self.id() && !names.is_empty() && !recently {
                    if self.answered_query.len() >= MAX_OPEN_REQUESTS {
                        self.answered_query.clear();
                    }
                    self.answered_query.insert(from, Instant::now());
                    self.queue(from, &Msg::Services { names })?;
                }
            }
            Msg::Services { names } => {
                if self
                    .queried
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(30))
                {
                    self.events.push(Event::Services { from, names });
                }
            }
            Msg::Request { id, service, body } => {
                if body.len() > MAX_BODY {
                    return Ok(());
                }
                if service == GATEWAY_SERVICE {
                    return self.serve_gateway(from, id, &body);
                }
                if !self.services.contains(&service) {
                    return self.answer(from, id, STATUS_NO_SERVICE, b"");
                }
                if self.to_answer.len() >= MAX_OPEN_REQUESTS {
                    return self.answer(from, id, STATUS_DENIED, b"busy");
                }
                self.to_answer.insert((from, id), Instant::now());
                self.events.push(Event::Request {
                    from,
                    id,
                    service,
                    body,
                });
            }
            Msg::Response {
                id,
                status,
                total,
                offset,
                data,
            } => {
                let Some(a) = self.asked.get_mut(&id).filter(|a| a.to == from) else {
                    return Ok(());
                };
                let total = total as usize;
                if total > MAX_RESPONSE
                    || offset as usize != a.body.len()
                    || a.body.len() + data.len() > total
                {
                    return Ok(());
                }
                a.status = status;
                a.body.extend_from_slice(&data);
                a.deadline = Instant::now() + STALLED;
                if a.body.len() == total {
                    if let Some(a) = self.asked.remove(&id) {
                        self.events.push(Event::Response {
                            from,
                            id,
                            status: a.status,
                            body: a.body,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    // ---- the loop ------------------------------------------------------

    /// Receive, time out, send, and report.
    pub fn poll(&mut self) -> io::Result<Vec<Event>> {
        for _ in 0..64 {
            match self.node.try_recv()? {
                Some(message) => self.events.push(Event::Message(message)),
                None => break,
            }
        }
        for (to, id) in self.node.take_delivered() {
            self.events.push(Event::Delivered { to, id });
        }
        for data in self.node.take_data() {
            let Some(msg) = Msg::decode(&data.bytes) else {
                continue;
            };
            // A peer that makes us answer faster than we can send is ignored
            // until the queue drains.
            match self.handle(data.source, data.private, msg) {
                Err(e) if e.kind() != io::ErrorKind::WouldBlock => return Err(e),
                _ => {}
            }
        }
        match self.finish_fetches() {
            Err(e) if e.kind() != io::ErrorKind::WouldBlock => return Err(e),
            _ => {}
        }
        self.expire();
        self.pump()?;
        Ok(std::mem::take(&mut self.events))
    }

    fn expire(&mut self) {
        let events = &mut self.events;
        self.files_out.retain(|&(peer, id), f| {
            if f.accepted && f.sent > f.acked && f.progress.elapsed() >= REWIND_AFTER {
                // Go back to the last acknowledged byte, but keep counting
                // the time without real progress.
                f.sent = f.acked;
            }
            let limit = if f.accepted { STALLED } else { OFFER_LIFETIME };
            let keep = f.progress.elapsed() < limit;
            if !keep {
                events.push(Event::FileFailed {
                    peer,
                    id,
                    why: "timed out".into(),
                });
            }
            keep
        });
        let stale: Vec<Key> = self
            .files_in
            .iter()
            .filter(|(_, f)| match f {
                FileIn::Offered { at, .. } => at.elapsed() >= OFFER_LIFETIME,
                FileIn::Receiving(r) => r.progress.elapsed() >= STALLED,
            })
            .map(|(k, _)| *k)
            .collect();
        for (peer, id) in stale {
            self.drop_incoming((peer, id));
            self.events.push(Event::FileFailed {
                peer,
                id,
                why: "timed out".into(),
            });
        }
        let late: Vec<Id> = self
            .asked
            .iter()
            .filter(|(_, a)| Instant::now() >= a.deadline)
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            if let Some(a) = self.asked.remove(&id) {
                self.events.push(Event::RequestFailed { to: a.to, id });
            }
        }
        self.to_answer.retain(|_, at| at.elapsed() < STALLED);
        self.outbox.retain(|u| u.queued.elapsed() < UNSENT_LIFETIME);
    }

    /// Send what is due, no faster than the bridge allows.
    fn pump(&mut self) -> io::Result<()> {
        let now = Instant::now();
        self.next_send = self.next_send.max(now - SEND_EVERY * SEND_BURST);
        // Peers we are still agreeing keys with: their messages wait.
        let mut waiting: HashSet<NodeId> = HashSet::new();
        let mut index = 0;
        while self.next_send <= now && index < self.outbox.len() {
            let to = self.outbox[index].to;
            if waiting.contains(&to) || !self.node.open_session(to)? {
                waiting.insert(to);
                index += 1;
                continue;
            }
            if let Some(unsent) = self.outbox.remove(index) {
                send_or_drop(&self.node, to, &unsent.bytes)?;
                self.next_send += SEND_EVERY;
            }
        }
        while self.next_send <= now {
            let Some((to, bytes)) = self.next_chunk() else {
                break;
            };
            if self.node.open_session(to)? {
                send_or_drop(&self.node, to, &bytes)?;
            }
            self.next_send += SEND_EVERY;
        }
        Ok(())
    }
}

/// A session can lapse between the check and the send; that message is lost,
/// not the connection.
fn send_or_drop(node: &NodeClient, to: NodeId, bytes: &[u8]) -> io::Result<()> {
    match node.send_data(to, bytes) {
        Err(e) if e.kind() != io::ErrorKind::InvalidInput => Err(e),
        _ => Ok(()),
    }
}

/// Split a gateway response body into content type and page.
pub fn split_page(body: &[u8]) -> (String, &[u8]) {
    match body.iter().position(|b| *b == b'\n') {
        Some(at) => (
            String::from_utf8_lossy(&body[..at]).into_owned(),
            &body[at + 1..],
        ),
        None => (String::new(), body),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hostile_names_become_harmless() {
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name("..\\..\\a.exe"), "a.exe");
        assert_eq!(safe_name("..."), "file");
        assert_eq!(safe_name(".bashrc"), "bashrc");
        assert_eq!(safe_name("a\u{202e}gpj.exe"), "agpj.exe");
        assert_eq!(safe_name("x\n\0:y"), "xy");
        assert_eq!(safe_name("صورة.jpg"), "صورة.jpg");
        assert!(safe_name(&"م".repeat(300)).len() <= 150);
    }
}

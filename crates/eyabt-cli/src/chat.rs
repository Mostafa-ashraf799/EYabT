// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Interactive chat on top of [`NodeClient`]: one typed line in, lines to show out.
//!
//! Local names for long node IDs are kept in a small private file. Names are
//! only ours: nothing a peer says can set or change one.

use crate::{parse_node_id_hex, MessageId, NodeClient};
use eyabt_proto::NodeId;
use eyabt_sdk::write_private;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io;
use std::path::PathBuf;

const MAX_NAMES: usize = 256;
const MAX_NAME_CHARS: usize = 24;
/// Longest line that is sent.
const MAX_LINE_CHARS: usize = 4_000;
/// Fewest hex digits that may stand for an ID. Anyone can make keys until a
/// short prefix matches a friend's; 64 bits is out of reach.
const MIN_PREFIX: usize = 16;

pub const CHAT_HELP: &str = "\
  /to WHO         talk to WHO (a name, an ID, or the start of a known ID)
  /add NAME ID    remember NAME for that ID
  /peers          who we know
  /me             our own ID
  /quit           leave
  anything else   is sent to the current peer";

/// Make text from a peer safe to print: terminal escape sequences and the
/// characters that reorder text on screen are replaced.
pub fn printable(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\t' => ' ',
            // Line separators and the characters that reorder text.
            '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '\u{fffd}',
            c if c.is_control() => '\u{fffd}',
            c => c,
        })
        .collect()
}

fn short(id: &NodeId) -> String {
    id.to_string().chars().take(MIN_PREFIX).collect()
}

fn valid_name(name: &str) -> bool {
    let count = name.chars().count();
    (1..=MAX_NAME_CHARS).contains(&count)
        && name
            .chars()
            .all(|c| c.is_alphanumeric() || c == '-' || c == '_')
}

/// What the caller should do after a line.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub show: Vec<String>,
    pub quit: bool,
}

impl Reply {
    fn say(text: impl Into<String>) -> Self {
        Self {
            show: vec![text.into()],
            quit: false,
        }
    }
}

pub struct Chat {
    node: NodeClient,
    names_file: PathBuf,
    names: BTreeMap<String, NodeId>,
    /// Senders heard during this run.
    heard: BTreeSet<[u8; 32]>,
    peer: Option<NodeId>,
    /// Sent and not yet confirmed: id -> first words.
    waiting: HashMap<MessageId, String>,
    mailed_seen: u64,
}

impl Chat {
    /// Load saved names from `names_file` (missing is fine).
    pub fn new(node: NodeClient, names_file: PathBuf) -> io::Result<Self> {
        let mut names = BTreeMap::new();
        match std::fs::read_to_string(&names_file) {
            Ok(text) => {
                for line in text.lines().take(MAX_NAMES) {
                    let entry = line.split_once(' ').and_then(|(name, id)| {
                        Some((name, parse_node_id_hex(id).ok()?)).filter(|(n, _)| valid_name(n))
                    });
                    let Some((name, id)) = entry else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("{}: unreadable line", names_file.display()),
                        ));
                    };
                    names.insert(name.to_string(), id);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(Self {
            node,
            names_file,
            names,
            heard: BTreeSet::new(),
            peer: None,
            waiting: HashMap::new(),
            mailed_seen: 0,
        })
    }

    pub fn node(&self) -> &NodeClient {
        &self.node
    }

    pub fn peer(&self) -> Option<NodeId> {
        self.peer
    }

    /// Messages still without a receipt.
    pub fn unconfirmed(&self) -> usize {
        self.waiting.len()
    }

    fn label(&self, id: &NodeId) -> String {
        self.names
            .iter()
            .find(|(_, v)| *v == id)
            .map_or_else(|| short(id), |(name, _)| name.clone())
    }

    fn known(&self) -> BTreeSet<[u8; 32]> {
        let mut all = self.heard.clone();
        all.extend(self.names.values().map(|id| id.0));
        all.extend(self.node.contacts().into_iter().map(|id| id.0));
        all
    }

    /// A name, a full ID, or an unambiguous start of a known ID.
    fn resolve(&self, who: &str) -> Result<NodeId, String> {
        if let Some(id) = self.names.get(who) {
            return Ok(*id);
        }
        if let Ok(id) = parse_node_id_hex(who) {
            return Ok(id);
        }
        let prefix = who.to_ascii_lowercase();
        let matches: Vec<NodeId> = self
            .known()
            .into_iter()
            .map(NodeId)
            .filter(|id| prefix.len() >= MIN_PREFIX && id.to_string().starts_with(&prefix))
            .collect();
        match matches.as_slice() {
            [one] => Ok(*one),
            [] => Err(format!(
                "I do not know '{}'; see /peers or /add",
                printable(who)
            )),
            _ => Err(format!("'{}' matches several IDs", printable(who))),
        }
    }

    /// Handle one typed line.
    pub fn line(&mut self, line: &str) -> io::Result<Reply> {
        let line = line.trim();
        if line.is_empty() {
            return Ok(Reply::default());
        }
        let Some(command) = line.strip_prefix('/') else {
            return self.send(line);
        };
        let mut words = command.split_whitespace();
        Ok(match (words.next(), words.next(), words.next()) {
            (Some("quit"), None, _) => Reply {
                show: Vec::new(),
                quit: true,
            },
            (Some("help"), None, _) => Reply::say(CHAT_HELP),
            (Some("me"), None, _) => Reply::say(self.node.id().to_string()),
            (Some("peers"), None, _) => self.peers(),
            (Some("to"), Some(who), None) => self.to(who),
            (Some("add"), Some(name), Some(id)) => self.add(name, id)?,
            _ => Reply::say("unknown command; see /help"),
        })
    }

    /// Choose who the next lines go to.
    pub fn to(&mut self, who: &str) -> Reply {
        match self.resolve(who) {
            Ok(id) => {
                self.peer = Some(id);
                Reply::say(format!("* talking to {}", self.label(&id)))
            }
            Err(why) => Reply::say(why),
        }
    }

    fn peers(&self) -> Reply {
        let show: Vec<String> = self
            .known()
            .into_iter()
            .map(NodeId)
            .map(|id| {
                let mark = if self.peer == Some(id) { '*' } else { ' ' };
                format!("{mark} {}  {id}", self.label(&id))
            })
            .collect();
        if show.is_empty() {
            Reply::say("nobody yet; use /to ID")
        } else {
            Reply { show, quit: false }
        }
    }

    fn add(&mut self, name: &str, id: &str) -> io::Result<Reply> {
        if !valid_name(name) {
            return Ok(Reply::say("a name is up to 24 letters, digits, - or _"));
        }
        let Ok(id) = parse_node_id_hex(id) else {
            return Ok(Reply::say("that is not a node ID (64 hex digits)"));
        };
        if self.names.len() >= MAX_NAMES && !self.names.contains_key(name) {
            return Ok(Reply::say("the name list is full"));
        }
        self.names.insert(name.to_string(), id);
        self.node.befriend(id)?;
        let text: String = self
            .names
            .iter()
            .map(|(n, i)| format!("{n} {i}\n"))
            .collect();
        write_private(&self.names_file, text.as_bytes())?;
        Ok(Reply::say(format!("* {name} is {}", short(&id))))
    }

    fn send(&mut self, text: &str) -> io::Result<Reply> {
        let Some(peer) = self.peer else {
            return Ok(Reply::say("nobody chosen yet: /to WHO"));
        };
        if text.chars().count() > MAX_LINE_CHARS {
            return Ok(Reply::say("that line is too long, nothing was sent"));
        }
        match self.node.send_text(peer, text) {
            Ok(id) => {
                self.waiting.insert(id, text.chars().take(20).collect());
                Ok(Reply::default())
            }
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Err(e),
            Err(e) => Ok(Reply::say(format!("not sent: {e}"))),
        }
    }

    /// Handle what arrived. Call often; returns lines to show.
    pub fn poll(&mut self) -> io::Result<Vec<String>> {
        let mut show = Vec::new();
        while let Some(message) = self.node.try_recv()? {
            self.heard.insert(message.source.0);
            let named = self.names.values().any(|id| *id == message.source);
            // Someone we have not named is marked, so it cannot pass as a friend.
            let who = if named {
                self.label(&message.source)
            } else {
                format!("?{}", short(&message.source))
            };
            let lock = if message.encrypted {
                ""
            } else {
                " (not encrypted)"
            };
            show.push(format!("<{who}>{lock} {}", printable(&message.text)));
            // Only choose for the user when they have not chosen, and only
            // someone they named: otherwise a stranger would get what they type.
            if self.peer.is_none() && named {
                self.peer = Some(message.source);
                show.push(format!("* replies go to {who}"));
            } else if self.peer.is_none() {
                show.push(format!("* to answer: /to {}", short(&message.source)));
            }
        }
        for (_, id) in self.node.take_delivered() {
            if let Some(words) = self.waiting.remove(&id) {
                show.push(format!("* delivered: {}", printable(&words)));
            }
        }
        let mailed = self.node.mailed();
        if mailed > self.mailed_seen {
            self.mailed_seen = mailed;
            show.push("* no answer: left as offline mail at the bridge".to_string());
        }
        Ok(show)
    }
}

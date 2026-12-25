// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Blocking nodes, and retiring or replacing a key.
//!
//! A node ID is its public key, so a new key is a new ID. A *certificate* lets
//! the owner say so: signed by the old key (and by the new one, when there is
//! one). It is passed to friends by hand, and each decides whether to accept
//! it: whoever steals a key can sign one too, so check with the person first.

use crate::identity::{hex, renew, unhex};
use crate::{load_or_create, parse_node_id_hex, write_private, NodeId};
use eyabt_core::{node_id_from_public_key, verify, Identity};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

const PREFIX: &str = "EYROT1";
const MAX_BLOCKED: usize = 4096;

/// `<identity file>.<suffix>`.
pub fn beside(identity_file: &Path, suffix: &str) -> PathBuf {
    let mut name = identity_file.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

/// The nodes this identity ignores. A missing list is empty; a damaged one is
/// an error, never silently ignored.
pub fn load_blocked(identity_file: &Path) -> Result<BTreeSet<NodeId>, String> {
    let path = beside(identity_file, "blocked");
    match std::fs::read_to_string(&path) {
        Ok(text) => text
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| parse_node_id_hex(l).map_err(|e| format!("{}: {e}", path.display())))
            .collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

fn save_blocked(identity_file: &Path, list: &BTreeSet<NodeId>) -> Result<(), String> {
    if list.len() > MAX_BLOCKED {
        return Err("the block list is full".into());
    }
    let text: String = list.iter().map(|id| format!("{id}\n")).collect();
    write_private(&beside(identity_file, "blocked"), text.as_bytes()).map_err(|e| e.to_string())
}

/// Block or unblock `node`. Running programs see it when they next start.
pub fn set_block(identity_file: &Path, node: NodeId, blocked: bool) -> Result<(), String> {
    let mut list = load_blocked(identity_file)?;
    if blocked {
        list.insert(node);
    } else {
        list.remove(&node);
    }
    save_blocked(identity_file, &list)
}

/// What a certificate says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Change {
    pub old: NodeId,
    /// `None`: the old key is retired with no replacement.
    pub new: Option<NodeId>,
}

fn statement(old: &[u8; 32], new: &[u8; 32]) -> Vec<u8> {
    [b"eyabt-rotate-v1".as_slice(), old, new].concat()
}

fn certificate(old: &Identity, new: Option<&Identity>) -> String {
    let new_key = new.map_or([0u8; 32], Identity::public_key);
    let text = statement(&old.public_key(), &new_key);
    format!(
        "{PREFIX}:{}:{}:{}:{}",
        hex(&old.public_key()),
        hex(&new_key),
        hex(&old.sign(&text)),
        hex(&new.map_or([0u8; 64], |n| n.sign(&text))),
    )
}

/// Check a certificate's signatures and return what it says.
pub fn read_certificate(text: &str) -> Result<Change, String> {
    let bad = || "not a valid certificate".to_string();
    let parts: Vec<&str> = text.trim().split(':').collect();
    let [PREFIX, old, new, old_sig, new_sig] = parts.as_slice() else {
        return Err(bad());
    };
    let key = |t: &str| -> Result<[u8; 32], String> {
        unhex(t).and_then(|b| b.try_into().ok()).ok_or_else(bad)
    };
    let signature = |t: &str| -> Result<[u8; 64], String> {
        unhex(t).and_then(|b| b.try_into().ok()).ok_or_else(bad)
    };
    let (old, new) = (key(old)?, key(new)?);
    let text = statement(&old, &new);
    verify(&old, &text, &signature(old_sig)?).map_err(|_| bad())?;
    let new = if new == [0u8; 32] {
        None
    } else {
        verify(&new, &text, &signature(new_sig)?).map_err(|_| bad())?;
        Some(node_id_from_public_key(&new))
    };
    Ok(Change {
        old: node_id_from_public_key(&old),
        new,
    })
}

/// A certificate retiring this key. Make one in advance and keep it offline:
/// you cannot make it after losing the key.
pub fn revocation(identity_file: &Path) -> Result<String, String> {
    if !identity_file.exists() {
        return Err(format!("{} does not exist", identity_file.display()));
    }
    let (identity, _) = load_or_create(identity_file)?;
    Ok(certificate(&identity, None))
}

/// Give this identity file a new key. The old key and its state are kept as
/// `.old` files. Returns the new ID and the certificate to send to friends.
pub fn rotate(identity_file: &Path) -> Result<(NodeId, String), String> {
    let (old, new) = renew(identity_file, &beside(identity_file, "old"))?;
    let text = certificate(&old, Some(&new));
    write_private(&beside(identity_file, "certificate"), text.as_bytes())
        .map_err(|e| e.to_string())?;
    // Prekeys and pending mail belong to the old key.
    let state = beside(identity_file, "mail");
    if state.exists() {
        std::fs::rename(&state, beside(identity_file, "mail.old")).map_err(|e| e.to_string())?;
    }
    Ok((new.node_id(), text))
}

/// Accept someone's certificate: saved names move to the new ID and the old
/// key is blocked.
pub fn accept_certificate(identity_file: &Path, text: &str) -> Result<Change, String> {
    let change = read_certificate(text)?;
    let mut list = load_blocked(identity_file)?;
    let was_blocked = !list.insert(change.old);
    if let Some(new) = change.new {
        // A new key does not get someone out of a block.
        if was_blocked {
            list.insert(new);
        }
        let names = beside(identity_file, "names");
        match std::fs::read_to_string(&names) {
            Ok(saved) => {
                let moved = saved.replace(&change.old.to_string(), &new.to_string());
                write_private(&names, moved.as_bytes()).map_err(|e| e.to_string())?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.to_string()),
        }
    }
    save_blocked(identity_file, &list)?;
    Ok(change)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificates_cannot_be_forged_or_edited() {
        let (old, new, thief) = (
            Identity::from_seed(&[1; 32]),
            Identity::from_seed(&[2; 32]),
            Identity::from_seed(&[3; 32]),
        );
        let good = certificate(&old, Some(&new));
        assert_eq!(
            read_certificate(&good).unwrap(),
            Change {
                old: old.node_id(),
                new: Some(new.node_id())
            }
        );
        let gone = certificate(&old, None);
        assert_eq!(read_certificate(&gone).unwrap().new, None);
        // Point it at another key without the old key's signature.
        let swapped = good.replace(&hex(&new.public_key()), &hex(&thief.public_key()));
        assert!(read_certificate(&swapped).is_err());
        // Claim to replace someone else's key.
        let claimed = certificate(&thief, Some(&new))
            .replace(&hex(&thief.public_key()), &hex(&old.public_key()));
        assert!(read_certificate(&claimed).is_err());
        // Turn a replacement into a plain retirement.
        let cut = good.replace(&hex(&new.public_key()), &"0".repeat(64));
        assert!(read_certificate(&cut).is_err());
        for junk in ["", "EYROT1", "EYROT1:::::", &good[..good.len() - 2]] {
            assert!(read_certificate(junk).is_err());
        }
    }
}

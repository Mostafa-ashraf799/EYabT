// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The node's long-term identity on disk: a 32-byte Ed25519 seed stored as hex.
//!
//! The file is created with owner-only permissions (0600 on Unix) and is never
//! logged. Losing it means a new node ID; leaking it lets someone impersonate
//! this node.

use eyabt_core::{Identity, Rng};
use eyabt_proto::NodeId;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

/// Randomness straight from the operating system.
pub struct OsRng;

impl Rng for OsRng {
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        // The OS RNG failing is unrecoverable: refuse to continue rather than
        // hand out predictable key material.
        if getrandom::getrandom(dest).is_err() {
            eprintln!("fatal: the operating system random generator is unavailable");
            std::process::exit(70);
        }
    }
}

/// Load the identity from `path`, or create and save a new one if the file
/// does not exist. An existing but malformed file is an error, never
/// silently replaced. The flag is `true` when a new identity was created.
pub fn load_or_create(path: &Path) -> Result<(Identity, bool), String> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let seed = parse_seed(text.trim())
                .ok_or_else(|| format!("{} is not a valid identity file", path.display()))?;
            Ok((Identity::from_seed(&seed), false))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut seed = [0u8; 32];
            OsRng.fill_bytes(&mut seed);
            if seed == [0u8; 32] {
                return Err("random generator returned an all-zero seed".into());
            }
            write_new(path, &seed).map_err(|e| format!("cannot save {}: {e}", path.display()))?;
            Ok((Identity::from_seed(&seed), true))
        }
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

fn write_new(path: &Path, seed: &[u8; 32]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    writeln!(file, "{}", hex(seed))?;
    file.sync_all()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_seed(text: &str) -> Option<[u8; 32]> {
    parse_hex32(text).filter(|s| *s != [0u8; 32])
}

fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

/// Parse a node ID given as 64 hex characters.
pub fn parse_node_id_hex(text: &str) -> Result<NodeId, String> {
    parse_hex32(text.trim())
        .map(NodeId)
        .ok_or_else(|| "a node ID must be exactly 64 hex characters".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("eyabt-id-test-{}-{name}", std::process::id()));
        let _ = fs::remove_file(&p);
        p
    }

    #[test]
    fn creates_then_reloads_the_same_identity() {
        let path = temp_path("roundtrip");
        let (first, created) = load_or_create(&path).unwrap();
        assert!(created);
        let (second, created_again) = load_or_create(&path).unwrap();
        assert!(!created_again);
        assert_eq!(first.node_id(), second.node_id());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "identity file must be owner-only");
        }
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_malformed_file_is_an_error_and_is_left_alone() {
        let path = temp_path("bad");
        fs::write(&path, "not hex").unwrap();
        assert!(load_or_create(&path).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "not hex");
        fs::write(&path, "00".repeat(32)).unwrap();
        assert!(load_or_create(&path).is_err(), "all-zero seed is refused");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn node_id_hex_parsing() {
        let id = Identity::from_seed(&[3; 32]).node_id();
        assert_eq!(parse_node_id_hex(&id.to_string()).unwrap(), id);
        assert!(parse_node_id_hex("abc").is_err());
        assert!(parse_node_id_hex(&"zz".repeat(32)).is_err());
        assert!(parse_node_id_hex(&"é".repeat(32)).is_err());
    }
}

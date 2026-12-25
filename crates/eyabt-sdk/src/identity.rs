// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! The node's long-term identity on disk: a 32-byte Ed25519 seed, as hex or
//! encrypted with a passphrase (Argon2id + ChaCha20-Poly1305).
//!
//! The file is created with owner-only permissions (0600 on Unix) and is never
//! logged. Losing it means a new node ID; leaking it lets someone impersonate
//! this node.

use crate::write_private;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use eyabt_core::{Identity, Rng};
use eyabt_proto::NodeId;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use zeroize::Zeroizing;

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

const SEALED: &str = "EYID1";
/// Argon2id cost: 64 MiB and three passes, so guessing is slow.
const MEMORY_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;
/// Shortest passphrase we will protect a key with.
pub const MIN_PASSPHRASE: usize = 8;

fn stretch(passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(MEMORY_KIB, PASSES, 1, Some(32)).map_err(|e| e.to_string())?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key[..])
        .map_err(|e| e.to_string())?;
    Ok(key)
}

/// The file text for `seed` protected by `passphrase`.
fn seal_seed(seed: &[u8; 32], passphrase: &str) -> Result<String, String> {
    let (mut salt, mut nonce) = ([0u8; 16], [0u8; 12]);
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    let key = stretch(passphrase, &salt)?;
    let sealed = ChaCha20Poly1305::new((&*key).into())
        .encrypt(
            (&nonce).into(),
            Payload {
                msg: seed,
                aad: SEALED.as_bytes(),
            },
        )
        .map_err(|_| "encryption failed".to_string())?;
    Ok(format!(
        "{SEALED}:{}:{}:{}\n",
        hex(&salt),
        hex(&nonce),
        hex(&sealed)
    ))
}

fn open_seed(text: &str, passphrase: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let damaged = || "damaged encrypted identity file".to_string();
    let mut parts = text.split(':').skip(1).map(unhex);
    let (Some(Some(salt)), Some(Some(nonce)), Some(Some(sealed))) =
        (parts.next(), parts.next(), parts.next())
    else {
        return Err(damaged());
    };
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| damaged())?;
    if salt.len() != 16 {
        return Err(damaged());
    }
    let key = stretch(passphrase, &salt)?;
    let plain = Zeroizing::new(
        ChaCha20Poly1305::new((&*key).into())
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &sealed,
                    aad: SEALED.as_bytes(),
                },
            )
            .map_err(|_| "wrong passphrase, or the file was changed".to_string())?,
    );
    let seed: [u8; 32] = plain.as_slice().try_into().map_err(|_| damaged())?;
    Ok(Zeroizing::new(seed))
}

/// The passphrase from `variable`, or typed at the terminal.
fn ask(variable: &str, prompt: &str) -> Result<Zeroizing<String>, String> {
    if let Ok(value) = std::env::var(variable) {
        return Ok(Zeroizing::new(value));
    }
    if !io::stdin().is_terminal() {
        return Err(format!("a passphrase is needed: set {variable}"));
    }
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|e| format!("cannot read the passphrase: {e}"))
}

/// A secret seed and whether its file was encrypted.
type Seed = (Zeroizing<[u8; 32]>, bool);

/// The seed in an identity file, asking for the passphrase if it has one. The
/// flag says whether it was encrypted.
fn read_seed(path: &Path) -> Result<Option<Seed>, String> {
    let text = match fs::read_to_string(path) {
        Ok(text) => Zeroizing::new(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
    };
    let text = text.trim();
    let invalid = |why: String| format!("{}: {why}", path.display());
    if text.starts_with(SEALED) {
        let passphrase = ask("EYABT_PASSPHRASE", "identity passphrase: ")?;
        return open_seed(text, &passphrase)
            .map(|seed| Some((seed, true)))
            .map_err(invalid);
    }
    parse_seed(text)
        .map(|seed| Some((Zeroizing::new(seed), false)))
        .ok_or_else(|| invalid("not a valid identity file".into()))
}

fn replace_seed(path: &Path, seed: &[u8; 32], passphrase: Option<&str>) -> Result<(), String> {
    let text = Zeroizing::new(match passphrase {
        Some(p) if p.len() < MIN_PASSPHRASE => {
            return Err(format!(
                "a passphrase needs at least {MIN_PASSPHRASE} characters"
            ))
        }
        Some(p) => seal_seed(seed, p)?,
        None => format!("{}\n", hex(seed)),
    });
    write_private(path, text.as_bytes()).map_err(|e| format!("cannot save {}: {e}", path.display()))
}

/// Set, change or (with `remove`) take off the passphrase of an identity file.
/// Returns whether it is encrypted now.
pub fn change_passphrase(path: &Path, remove: bool) -> Result<bool, String> {
    let Some((seed, _)) = read_seed(path)? else {
        return Err(format!("{} does not exist", path.display()));
    };
    if remove {
        replace_seed(path, &seed, None)?;
        return Ok(false);
    }
    let new = ask("EYABT_NEW_PASSPHRASE", "new passphrase: ")?;
    if std::env::var_os("EYABT_NEW_PASSPHRASE").is_none() {
        let again = ask("EYABT_NEW_PASSPHRASE", "the same again: ")?;
        if *new != *again {
            return Err("the two passphrases differ".into());
        }
    }
    replace_seed(path, &seed, Some(&new))?;
    Ok(true)
}

/// Replace the identity in `path` with a new one, keeping the old file as
/// `<path>.old`. The new file is protected the same way. Returns both.
pub(crate) fn renew(path: &Path, old_path: &Path) -> Result<(Identity, Identity), String> {
    let Some((old_seed, sealed)) = read_seed(path)? else {
        return Err(format!("{} does not exist", path.display()));
    };
    if old_path.exists() {
        return Err(format!(
            "{} already exists; move it away first",
            old_path.display()
        ));
    }
    let passphrase = if sealed {
        Some(ask("EYABT_PASSPHRASE", "identity passphrase again: ")?)
    } else {
        None
    };
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut seed[..]);
    fs::copy(path, old_path).map_err(|e| format!("cannot keep the old key: {e}"))?;
    replace_seed(path, &seed, passphrase.as_ref().map(|p| p.as_str()))?;
    Ok((Identity::from_seed(&old_seed), Identity::from_seed(&seed)))
}

/// Load the identity from `path`, or create and save a new one if the file
/// does not exist. An existing but malformed file is an error, never
/// silently replaced. The flag is `true` when a new identity was created.
pub fn load_or_create(path: &Path) -> Result<(Identity, bool), String> {
    if let Some((seed, _)) = read_seed(path)? {
        return Ok((Identity::from_seed(&seed), false));
    }
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    if seed == [0u8; 32] {
        return Err("random generator returned an all-zero seed".into());
    }
    write_new(path, &seed).map_err(|e| format!("cannot save {}: {e}", path.display()))?;
    Ok((Identity::from_seed(&seed), true))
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

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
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
    fn a_sealed_seed_needs_the_right_passphrase_and_no_tampering() {
        let text = seal_seed(&[7; 32], "correct horse").unwrap();
        let text = text.trim();
        assert!(!text.contains(&hex(&[7; 32])));
        assert_eq!(*open_seed(text, "correct horse").unwrap(), [7; 32]);
        assert!(open_seed(text, "correct hors").is_err());
        let mut changed = text.to_string();
        let last = changed.pop().unwrap();
        changed.push(if last == '0' { '1' } else { '0' });
        assert!(open_seed(&changed, "correct horse").is_err());
        for cut in [5, 6, 20, 50] {
            assert!(open_seed(&text[..cut], "correct horse").is_err());
        }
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

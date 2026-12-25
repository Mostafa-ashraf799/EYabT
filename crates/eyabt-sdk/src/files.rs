// SPDX-License-Identifier: LicenseRef-EYabT-1.0
//! Private state files.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Write to an owner-only temporary file, then rename it over the old one.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut options = OpenOptions::new();
    // `create_new` refuses to follow a link someone left at the temporary name.
    options.write(true).create_new(true);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn a_planted_link_is_not_written_through() {
        let dir = std::env::temp_dir().join(format!("eyabt-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (target, path, tmp) = (dir.join("victim"), dir.join("state"), dir.join("state.tmp"));
        std::fs::write(&target, b"keep me").unwrap();
        symlink(&target, &tmp).unwrap();
        write_private(&path, b"secret").unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"keep me");
        assert_eq!(std::fs::read(&path).unwrap(), b"secret");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

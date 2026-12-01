//! The cluster key (§20.2): 32 random bytes shared by every node, in
//! `<state dir>/cluster.key` (64 hex digits, mode 0600). `tess cluster
//! create` makes it; a joining node gets a copy before `tess node add`
//! (`tess cluster key` / `tess cluster join-key`), like a join token.
//!
//! It authenticates the kernel transport (pushed to the module with the
//! membership view) and the daemons' admin messages. Without a key file
//! both run unauthenticated.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use tess_proto::auth::{KEY_LEN, Key};

pub const KEY_FILE: &str = "cluster.key";
/// Per-node X25519 identity private key (§20.2, §20.5), mode 0600.
pub const NODE_KEY_FILE: &str = "node.key";

pub fn path(dir: &Path) -> PathBuf {
    dir.join(KEY_FILE)
}

pub fn node_key_path(dir: &Path) -> PathBuf {
    dir.join(NODE_KEY_FILE)
}

/// Parse 64 hex digits.
pub fn parse(s: &str) -> io::Result<Key> {
    let s = s.trim();
    let bad = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "cluster key: 64 hex digits expected",
        )
    };
    if s.len() != 2 * KEY_LEN {
        return Err(bad());
    }
    let mut k = [0u8; KEY_LEN];
    for (i, b) in k.iter_mut().enumerate() {
        *b = u8::from_str_radix(s.get(2 * i..2 * i + 2).ok_or_else(bad)?, 16).map_err(|_| bad())?;
    }
    if k.iter().all(|b| *b == 0) {
        return Err(bad());
    }
    Ok(k)
}

pub fn format(k: &Key) -> String {
    crate::config::hex(k)
}

/// The key of this node, if it has one.
pub fn load(dir: &Path) -> io::Result<Option<Key>> {
    match fs::read_to_string(path(dir)) {
        Ok(t) => parse(&t).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Install `k` (root-only file, written atomically).
pub fn install(dir: &Path, k: &Key) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let p = path(dir);
    let tmp = p.with_extension("tmp");
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(format(k).as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &p)
}

/// A new random key.
pub fn generate() -> io::Result<Key> {
    let mut k = [0u8; KEY_LEN];
    fs::File::open("/dev/urandom")?.read_exact(&mut k)?;
    Ok(k)
}

/// Load this node's X25519 private key (`<dir>/node.key`), generating and
/// persisting a fresh mode-0600 key if it does not exist yet (§20.2).
pub fn load_or_generate_node_key(dir: &Path) -> io::Result<Key> {
    let p = node_key_path(dir);
    match fs::read_to_string(&p) {
        Ok(t) => parse(&t),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            let k = generate()?;
            let tmp = p.with_extension("tmp");
            {
                let mut f = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(0o600)
                    .open(&tmp)?;
                f.write_all(format(&k).as_bytes())?;
                f.write_all(b"\n")?;
                f.sync_all()?;
            }
            fs::rename(&tmp, &p)?;
            Ok(k)
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let d = std::env::temp_dir().join(format!("tess-key-{}", std::process::id()));
        assert_eq!(load(&d).unwrap(), None);
        let k = generate().unwrap();
        install(&d, &k).unwrap();
        assert_eq!(load(&d).unwrap(), Some(k));
        let _ = fs::remove_dir_all(&d);
        assert!(parse("00").is_err());
        assert!(parse(&"0".repeat(64)).is_err());
        assert!(parse(&"zz".repeat(32)).is_err());
    }
}

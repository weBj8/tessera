//! Durable state of the config store (§14.1) under `/var/lib/tessera`:
//!
//! ```text
//! node.toml     identity: cluster id, node id, name (written at join)
//! raft/hs       HardState (Wire), replaced atomically
//! raft/snap     Snapshot (Wire), replaced atomically
//! raft/log      entries after the snapshot: [u32 len][u32 crc32c][Entry]
//! ```
//!
//! Every write is fsynced before the daemon sends the messages that depend
//! on it. A torn record at the end of the log is dropped on load: it was
//! never acknowledged.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tess_proto::wire::Wire;
use tess_raft::{Entry, HardState, Restored, Snapshot};

pub const DEFAULT_DIR: &str = "/var/lib/tessera";

/// Who this node is (§14.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// 32 hex digits.
    pub cluster_id: String,
    pub node_id: u32,
    pub name: String,
}

pub struct Store {
    dir: PathBuf,
    /// Mirror of `raft/log`.
    log: Vec<Entry>,
    log_file: Option<File>,
}

fn other(e: impl ToString) -> io::Error {
    io::Error::other(e.to_string())
}

/// Write `data` to `path` atomically and durably.
fn replace(path: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(d) = path.parent() {
        File::open(d)?.sync_all()?;
    }
    Ok(())
}

fn record(e: &Entry) -> io::Result<Vec<u8>> {
    let body = e.to_vec().map_err(other)?;
    let mut v = Vec::with_capacity(body.len() + 8);
    v.extend_from_slice(&(body.len() as u32).to_le_bytes());
    v.extend_from_slice(&tess_format::crc::crc32c(&body).to_le_bytes());
    v.extend_from_slice(&body);
    Ok(v)
}

fn parse_log(b: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(h) = b.get(i..i + 8) {
        let (Some(len), Some(crc)) = (h.first_chunk::<4>(), h.last_chunk::<4>()) else {
            break;
        };
        let (len, crc) = (u32::from_le_bytes(*len) as usize, u32::from_le_bytes(*crc));
        let Some(body) = b.get(i + 8..i + 8 + len) else {
            break;
        };
        if tess_format::crc::crc32c(body) != crc {
            break;
        }
        match Entry::from_slice(body) {
            Ok(e) => out.push(e),
            Err(_) => break,
        }
        i += 8 + len;
    }
    out
}

impl Store {
    pub fn open(dir: &Path) -> io::Result<Self> {
        use std::os::unix::fs::PermissionsExt;
        let raft = dir.join("raft");
        fs::create_dir_all(&raft)?;
        // Root's only: the configuration holds S3 secret keys (§20.4).
        fs::set_permissions(&raft, fs::Permissions::from_mode(0o700))?;
        Ok(Self {
            dir: dir.to_owned(),
            log: Vec::new(),
            log_file: None,
        })
    }

    fn p(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn identity(&self) -> io::Result<Option<Identity>> {
        match fs::read_to_string(self.p("node.toml")) {
            Ok(t) => toml::from_str(&t).map(Some).map_err(other),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn set_identity(&self, id: &Identity) -> io::Result<()> {
        replace(
            &self.p("node.toml"),
            toml::to_string(id).map_err(other)?.as_bytes(),
        )
    }

    /// Load the Raft state (empty for a node that never joined).
    pub fn load(&mut self) -> io::Result<Restored> {
        let hard_state = match fs::read(self.p("raft/hs")) {
            Ok(b) => HardState::from_slice(&b).map_err(other)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => HardState::default(),
            Err(e) => return Err(e),
        };
        let snapshot = match fs::read(self.p("raft/snap")) {
            Ok(b) => Snapshot::from_slice(&b).map_err(other)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Snapshot::default(),
            Err(e) => return Err(e),
        };
        let raw = match fs::read(self.p("raft/log")) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        let mut log = parse_log(&raw);
        // Keep only the contiguous run after the snapshot.
        log.retain(|e| e.index > snapshot.index);
        let mut want = snapshot.index + 1;
        log.retain(|e| {
            let ok = e.index == want;
            if ok {
                want += 1;
            }
            ok
        });
        self.log = log.clone();
        self.rewrite_log()?;
        Ok(Restored {
            hard_state,
            snapshot,
            entries: log,
        })
    }

    pub fn save_hard_state(&self, hs: &HardState) -> io::Result<()> {
        replace(&self.p("raft/hs"), &hs.to_vec().map_err(other)?)
    }

    fn rewrite_log(&mut self) -> io::Result<()> {
        let mut buf = Vec::new();
        for e in &self.log {
            buf.extend(record(e)?);
        }
        replace(&self.p("raft/log"), &buf)?;
        self.log_file = Some(OpenOptions::new().append(true).open(self.p("raft/log"))?);
        Ok(())
    }

    /// Drop entries from index `from` on, then append `entries`.
    pub fn append(&mut self, truncate_from: Option<u64>, entries: &[Entry]) -> io::Result<()> {
        if let Some(t) = truncate_from
            && self.log.iter().any(|e| e.index >= t)
        {
            self.log.retain(|e| e.index < t);
            self.rewrite_log()?;
        }
        if entries.is_empty() {
            return Ok(());
        }
        let mut buf = Vec::new();
        for e in entries {
            buf.extend(record(e)?);
            self.log.push(e.clone());
        }
        let f = match self.log_file.as_mut() {
            Some(f) => f,
            None => {
                self.log_file = Some(
                    OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(self.p("raft/log"))?,
                );
                self.log_file.as_mut().ok_or_else(|| other("log file"))?
            }
        };
        f.write_all(&buf)?;
        f.sync_data()
    }

    /// Persist a snapshot and drop the log it covers.
    pub fn save_snapshot(&mut self, s: &Snapshot) -> io::Result<()> {
        replace(&self.p("raft/snap"), &s.to_vec().map_err(other)?)?;
        self.log.retain(|e| e.index > s.index);
        self.rewrite_log()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use tess_proto::wire::Bytes;
    use tess_raft::EntryKind;

    fn e(i: u64, t: u64) -> Entry {
        Entry {
            term: t,
            index: i,
            kind: EntryKind::Command(Bytes(vec![i as u8; 10])),
        }
    }

    #[test]
    fn persist_truncate_snapshot_torn_tail() {
        let d = std::env::temp_dir().join(format!("tess-store-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let mut s = Store::open(&d).unwrap();
        assert_eq!(s.load().unwrap().entries.len(), 0);
        s.save_hard_state(&HardState {
            term: 3,
            voted_for: 2,
        })
        .unwrap();
        s.append(None, &[e(1, 1), e(2, 1), e(3, 2)]).unwrap();
        s.append(Some(3), &[e(3, 3), e(4, 3)]).unwrap();
        let mut s = Store::open(&d).unwrap();
        let r = s.load().unwrap();
        assert_eq!(r.hard_state.term, 3);
        assert_eq!(r.entries, vec![e(1, 1), e(2, 1), e(3, 3), e(4, 3)]);
        s.save_snapshot(&Snapshot {
            index: 2,
            term: 1,
            voters: vec![1],
            data: Bytes(Vec::from(&b"cfg"[..])),
        })
        .unwrap();
        // A torn append at the end is dropped.
        let mut f = OpenOptions::new()
            .append(true)
            .open(d.join("raft/log"))
            .unwrap();
        f.write_all(&[9, 0, 0, 0, 1, 2]).unwrap();
        let mut s = Store::open(&d).unwrap();
        let r = s.load().unwrap();
        assert_eq!(r.snapshot.index, 2);
        assert_eq!(r.entries, vec![e(3, 3), e(4, 3)]);
        s.set_identity(&Identity {
            cluster_id: "00".repeat(16),
            node_id: 4,
            name: "n".into(),
        })
        .unwrap();
        assert_eq!(s.identity().unwrap().unwrap().node_id, 4);
        fs::remove_dir_all(&d).unwrap();
    }
}

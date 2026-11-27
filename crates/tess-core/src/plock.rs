//! POSIX byte-range locks (`fcntl` `F_SETLK`/`F_GETLK`, OFD locks) of one
//! file system, kept by its lock home: the token server node (§11.9).
//!
//! Every lock is held by an owner, `(node, owner)`, where `owner` is unique
//! on its node (the kernel's `fl_owner`). Locks of one owner never overlap
//! and adjacent locks of the same kind are merged, as POSIX requires;
//! setting a lock over part of an owner's lock of the other kind splits
//! it. Ranges are inclusive (`start..=end`).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use tess_proto::msg::{Plock, plock};
use tess_proto::types::{NodeId, PartMask};

fn overlap(a: &Plock, b: &Plock) -> bool {
    a.start <= b.end && b.start <= a.end
}

/// `a` ends right before `b` starts, or the other way round.
fn adjacent(a: &Plock, b: &Plock) -> bool {
    a.end.checked_add(1) == Some(b.start) || b.end.checked_add(1) == Some(a.start)
}

/// The locks of one file system.
#[derive(Debug, Default, Clone)]
pub struct PlockTable {
    files: BTreeMap<u64, Vec<(NodeId, Plock)>>,
}

impl PlockTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// The first lock of another owner that conflicts with `l`.
    pub fn test(&self, node: NodeId, l: &Plock) -> Option<(NodeId, Plock)> {
        if l.kind == plock::UNLOCK {
            return None;
        }
        self.files.get(&l.ino)?.iter().find_map(|(n, x)| {
            let other = *n != node || x.owner != l.owner;
            let excl = x.kind == plock::WRITE || l.kind == plock::WRITE;
            (other && excl && overlap(x, l)).then(|| (*n, x.clone()))
        })
    }

    /// Set `l` for owner `(node, l.owner)` (clear its range for
    /// `UNLOCK`), or return the conflicting lock and leave the table
    /// unchanged.
    pub fn set(&mut self, node: NodeId, l: &Plock) -> Result<(), (NodeId, Plock)> {
        if let Some(c) = self.test(node, l) {
            return Err(c);
        }
        self.apply(node, l);
        Ok(())
    }

    /// Set `l` without the conflict check (a lock the home already
    /// granted: the holder's own copy, reports to a new home).
    pub fn apply(&mut self, node: NodeId, l: &Plock) {
        let old = self.files.remove(&l.ino).unwrap_or_default();
        let mut out = Vec::with_capacity(old.len() + 2);
        let mut new = l.clone();
        for (n, x) in old {
            if n != node || x.owner != l.owner {
                out.push((n, x));
                continue;
            }
            if l.kind != plock::UNLOCK && x.kind == l.kind && (overlap(&x, l) || adjacent(&x, l)) {
                // Same kind touching the new lock: merged into it.
                new.start = new.start.min(x.start);
                new.end = new.end.max(x.end);
                continue;
            }
            if !overlap(&x, l) {
                out.push((n, x));
                continue;
            }
            // The part before and the part after the new range stay.
            if x.start < l.start {
                let mut a = x.clone();
                a.end = l.start - 1;
                out.push((n, a));
            }
            if x.end > l.end {
                let mut b = x;
                b.start = l.end + 1;
                out.push((n, b));
            }
        }
        if l.kind != plock::UNLOCK {
            out.push((node, new));
        }
        if !out.is_empty() {
            self.files.insert(l.ino, out);
        }
    }

    /// Drop every lock of `node` (it failed, or its mount went away).
    pub fn drop_node(&mut self, node: NodeId) {
        self.files.retain(|_, v| {
            v.retain(|(n, _)| *n != node);
            !v.is_empty()
        });
    }

    /// Whether `node` holds any lock.
    pub fn has_node(&self, node: NodeId) -> bool {
        self.files
            .values()
            .any(|v| v.iter().any(|(n, _)| *n == node))
    }

    /// Every lock `node` holds.
    pub fn of_node(&self, node: NodeId) -> Vec<Plock> {
        self.of_node_mask(node, PartMask::ALL)
    }

    /// Locks `node` holds on inodes covered by `mask` (§9.7, §15.2).
    pub fn of_node_mask(&self, node: NodeId, mask: PartMask) -> Vec<Plock> {
        let mut out = Vec::new();
        for (&ino, v) in &self.files {
            if !mask.contains_ino(ino) {
                continue;
            }
            for (n, l) in v {
                if *n == node {
                    out.push(l.clone());
                }
            }
        }
        out
    }

    /// Drop locks on inodes covered by `mask` (partitions moved to another
    /// token manager, §9.7).
    pub fn drop_mask(&mut self, mask: PartMask) {
        if mask.parts == 0 {
            return;
        }
        let mut drop_inos = Vec::new();
        for &ino in self.files.keys() {
            if mask.contains_ino(ino) {
                drop_inos.push(ino);
            }
        }
        for ino in drop_inos {
            self.files.remove(&ino);
        }
    }

    /// Locks on inode `ino`, for tests and status.
    pub fn on(&self, ino: u64) -> Vec<(NodeId, Plock)> {
        self.files.get(&ino).cloned().unwrap_or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use alloc::vec;

    fn lk(owner: u64, kind: u8, start: u64, end: u64) -> Plock {
        Plock {
            ino: 7,
            owner,
            pid: owner as u32,
            start,
            end,
            kind,
        }
    }

    fn ranges(t: &PlockTable) -> Vec<(NodeId, u64, u8, u64, u64)> {
        let mut v: Vec<_> = t
            .on(7)
            .into_iter()
            .map(|(n, l)| (n, l.owner, l.kind, l.start, l.end))
            .collect();
        v.sort_unstable();
        v
    }

    #[test]
    fn conflicts_between_owners_and_nodes() {
        let mut t = PlockTable::new();
        t.set(1, &lk(1, plock::READ, 0, 99)).unwrap();
        // Readers share, on any node.
        t.set(2, &lk(1, plock::READ, 50, 149)).unwrap();
        // A writer conflicts with both; the first conflict is reported.
        let (n, c) = t.set(3, &lk(9, plock::WRITE, 90, 95)).unwrap_err();
        assert_eq!((n, c.start, c.end), (1, 0, 99));
        // Same owner number on another node is another owner.
        assert!(t.set(2, &lk(1, plock::WRITE, 0, 10)).is_err());
        // Past every lock: fine. Up to u64::MAX (to EOF).
        t.set(3, &lk(9, plock::WRITE, 150, u64::MAX)).unwrap();
        assert!(t.test(1, &lk(5, plock::READ, 200, 200)).is_some());
        assert!(
            t.test(3, &lk(9, plock::READ, 200, 200)).is_none(),
            "own lock"
        );
    }

    #[test]
    fn posix_split_merge_and_unlock() {
        let mut t = PlockTable::new();
        t.set(1, &lk(1, plock::WRITE, 0, 99)).unwrap();
        // A read lock in the middle splits the write lock.
        t.set(1, &lk(1, plock::READ, 40, 59)).unwrap();
        assert_eq!(
            ranges(&t),
            vec![
                (1, 1, plock::READ, 40, 59),
                (1, 1, plock::WRITE, 0, 39),
                (1, 1, plock::WRITE, 60, 99)
            ]
        );
        // Write again over it: merged back into one lock.
        t.set(1, &lk(1, plock::WRITE, 40, 59)).unwrap();
        assert_eq!(ranges(&t), vec![(1, 1, plock::WRITE, 0, 99)]);
        // Adjacent of the same kind merges too.
        t.set(1, &lk(1, plock::WRITE, 100, 119)).unwrap();
        assert_eq!(ranges(&t), vec![(1, 1, plock::WRITE, 0, 119)]);
        // Unlock a hole, then everything.
        t.set(1, &lk(1, plock::UNLOCK, 10, 19)).unwrap();
        assert_eq!(
            ranges(&t),
            vec![(1, 1, plock::WRITE, 0, 9), (1, 1, plock::WRITE, 20, 119)]
        );
        t.set(1, &lk(1, plock::UNLOCK, 0, u64::MAX)).unwrap();
        assert!(t.is_empty());
    }

    #[test]
    fn failed_node_loses_its_locks() {
        let mut t = PlockTable::new();
        t.set(1, &lk(1, plock::WRITE, 0, 9)).unwrap();
        t.set(2, &lk(1, plock::WRITE, 10, 19)).unwrap();
        assert!(t.set(3, &lk(1, plock::WRITE, 0, 19)).is_err());
        t.drop_node(1);
        assert!(!t.has_node(1));
        assert!(t.set(3, &lk(1, plock::WRITE, 0, 9)).is_ok());
        assert_eq!(t.of_node(2).len(), 1);
    }
}

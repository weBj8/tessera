//! Copies a metadata write missed that its commit did not foresee (§12.3,
//! §12.4). A commit lists the copies on the disks that are down when it is
//! built in its own group; a disk that goes down while its I/O runs gives a
//! miss for the next one.

use alloc::collections::BTreeSet;

use super::cache::Loc;
use super::geo::sysino;
use super::ops::Fs;

impl<L: crate::sync::LockBackend> Fs<L> {
    /// The disks for which a commit built now lists what it misses.
    pub fn commit_lists(&self) -> BTreeSet<u32> {
        let mut out = BTreeSet::new();
        for d in self.alloc.down_snapshot() {
            if self.alloc.is_down_not_recovering(d) {
                out.insert(d);
            }
        }
        out
    }

    /// The copy at `at` of `len` bytes of metadata a commit, a checkpoint or a
    /// repair wrote missed the write: the owners of what it held go on the
    /// list with the next commit.
    pub fn missed_meta(&mut self, at: Loc, len: u64) {
        let log = match (&self.jnl, self.geometry()) {
            (Some(j), Some(g)) if j.has_copy_at(g, at) => {
                Some(sysino::JOURNAL_BASE + u64::from(j.slot))
            }
            _ => None,
        };
        match log {
            Some(ino) => self.miss_at(at, ino),
            None => self.miss_unknown(at, len),
        }
    }
}

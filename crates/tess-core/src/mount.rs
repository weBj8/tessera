//! The life of a mount (§15.5, §15.7): what each of its states stops, what a
//! failure and an unmount do, and when a commit runs or is saved.

/// The state of a mount. Several may hold at once: a withdrawn mount that is
/// expelled fails everything.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MountState {
    /// Mounted, and not being unmounted.
    pub mounted: bool,
    /// Shut down: ends once its last write has ended.
    pub stopping: bool,
    /// The node was expelled, or the mount alone was stopped.
    pub expelled: bool,
    /// Its tokens are forgotten and another node replays its journal.
    pub withdrawn: bool,
    /// Mounted with `errors=shutdown`: withdrawn, it serves no reads.
    pub errors_shutdown: bool,
}

/// What asks to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Want {
    /// An operation that changes nothing.
    Read,
    /// An operation that changes something.
    Change,
    /// Work the node does by itself: prefetch, reclaim, reports, operations
    /// other nodes ship here.
    Background,
}

/// Why something may not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Io,
    ReadOnly,
}

/// What an I/O error of the mount's metadata does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnFailure {
    /// The super block turns read-only.
    pub read_only: bool,
    /// The mount withdraws: it forgets its tokens and refuses revokes.
    pub withdraw: bool,
    /// The file system manager is told in the background. A mount that comes
    /// or goes tells it when it ends ([`MountState::leaves_withdrawn`]).
    pub tell: bool,
}

impl MountState {
    /// Whether `want` may start (`None`), or the error it gets.
    pub fn refuses(&self, want: Want) -> Option<Refusal> {
        let stopped = match want {
            _ if self.expelled => true,
            Want::Read => self.withdrawn && self.errors_shutdown,
            Want::Change if self.withdrawn && !self.errors_shutdown => {
                return Some(Refusal::ReadOnly);
            }
            Want::Change => self.withdrawn,
            Want::Background => self.withdrawn || !self.mounted,
        };
        stopped.then_some(Refusal::Io)
    }

    /// The core refuses changes after an I/O error; `reads`: it still serves
    /// reads (`errors=remount-ro`).
    pub fn on_failure(&self, reads: bool) -> OnFailure {
        let withdraw = !self.withdrawn && !self.expelled && !self.stopping;
        OnFailure {
            read_only: reads && self.mounted,
            withdraw,
            tell: withdraw && self.mounted,
        }
    }

    /// Whether a mount that ends (or never came up) leaves its journal to
    /// another node. `unclean`: the journal may name what is not home. That of
    /// an expelled node is replayed anyway. `locks`: a lock home may keep a
    /// POSIX lock for it, which only a recovery drops, after a shutdown too.
    pub fn leaves_withdrawn(&self, unclean: bool, locks: bool) -> bool {
        self.withdrawn || locks || (unclean && !self.expelled)
    }

    /// Whether the background commit has something to do. `missed`: copies
    /// that missed writes wait to be marked; `committing`: a commit's I/O
    /// runs; `due`: dirty metadata piled up.
    pub fn commit_now(&self, missed: bool, committing: bool, due: bool) -> bool {
        self.mounted && !self.expelled && (missed || (due && !committing))
    }
}

/// Whether the commit a caller waited for did what the caller wants, so that
/// it needs none of its own (§8.1). `full`: it wants a full group, which that
/// one may not have been; `revoke`: it commits for a revoke; `missed`: copies
/// that missed writes are still to be marked, which only a revoke leaves to
/// others; `committed`: the last request the commit covered; `mine`: the
/// caller's.
pub fn commit_covers(full: bool, revoke: bool, missed: bool, committed: i64, mine: i64) -> bool {
    !full && (revoke || !missed) && committed >= mine
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every combination of the state's flags.
    fn all() -> impl Iterator<Item = MountState> {
        (0u8..32).map(|b| MountState {
            mounted: b & 1 != 0,
            stopping: b & 2 != 0,
            expelled: b & 4 != 0,
            withdrawn: b & 8 != 0,
            errors_shutdown: b & 16 != 0,
        })
    }

    #[test]
    fn what_each_state_stops() {
        for s in all() {
            let (r, c, b) = (
                s.refuses(Want::Read),
                s.refuses(Want::Change),
                s.refuses(Want::Background),
            );
            let io = Some(Refusal::Io);
            if s.expelled || (s.withdrawn && s.errors_shutdown) {
                assert_eq!((r, c, b), (io, io, io), "{s:?}");
            } else if s.withdrawn {
                assert_eq!((r, c, b), (None, Some(Refusal::ReadOnly), io), "{s:?}");
            } else {
                // A mount that comes or goes runs its own operations.
                let bg = if s.mounted { None } else { io };
                assert_eq!((r, c, b), (None, None, bg), "{s:?}");
            }
        }
    }

    #[test]
    fn a_failed_mount_withdraws_once() {
        for s in all() {
            for reads in [false, true] {
                let f = s.on_failure(reads);
                let stopped = s.withdrawn || s.expelled || s.stopping;
                assert_eq!(f.withdraw, !stopped, "{s:?}");
                assert_eq!(f.tell, f.withdraw && s.mounted, "{s:?}");
                assert_eq!(f.read_only, reads && s.mounted, "{s:?}");
                if f.withdraw {
                    let after = MountState {
                        withdrawn: true,
                        ..s
                    };
                    assert!(!after.on_failure(reads).withdraw);
                    assert!(after.refuses(Want::Change).is_some());
                    assert!(after.leaves_withdrawn(false, false));
                }
            }
        }
    }

    /// While the mount goes, its tokens still answer revokes: with "nothing
    /// held" after a commit that failed, another node would change what the
    /// journal here names, and its replay would undo that.
    #[test]
    fn a_failure_during_unmount_withdraws_too() {
        let going = MountState::default();
        let f = going.on_failure(true);
        assert!(f.withdraw && !f.tell);
    }

    #[test]
    fn a_mount_that_ends_unclean_leaves_its_journal_to_others() {
        for s in all() {
            assert_eq!(s.leaves_withdrawn(false, false), s.withdrawn);
            assert!(s.leaves_withdrawn(false, true));
            assert_eq!(s.leaves_withdrawn(true, false), s.withdrawn || !s.expelled);
        }
    }

    #[test]
    fn when_the_background_commit_runs() {
        for s in all() {
            for b in 0u8..8 {
                let (missed, committing, due) = (b & 1 != 0, b & 2 != 0, b & 4 != 0);
                let runs = s.commit_now(missed, committing, due);
                assert_eq!(
                    runs,
                    s.mounted && !s.expelled && (missed || (due && !committing))
                );
            }
        }
    }

    #[test]
    fn a_commit_is_saved_only_by_one_that_covers_it() {
        for full in [false, true] {
            for revoke in [false, true] {
                for missed in [false, true] {
                    assert!(!commit_covers(full, revoke, missed, 4, 5));
                    for committed in [5, 6] {
                        let c = commit_covers(full, revoke, missed, committed, 5);
                        assert_eq!(c, !full && (revoke || !missed));
                    }
                }
            }
        }
    }
}

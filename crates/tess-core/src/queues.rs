//! What the module hands to workers, on which queue, and what it waits for
//! while it keeps its worker (§11.10).
//!
//! A queue runs a bounded number of works at once, and a work that waits keeps
//! its worker. So a queue must never fill with works that wait for one that
//! queues behind them, here or, through another node, there. [`waits_for`]
//! names every wait and [`stuck`] finds such a circle; the tests hold that
//! [`queue`] has none. `specs/quint/queues.qnt` checks the steps with a single
//! worker per queue. The kernel reports what its workers do ([`Watch`]).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// What runs on a worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Work {
    /// Map a group of blocks for writeback, here or at the file's metanode.
    Map = 1,
    /// Write blocks that are mapped, or a part of one, mapping it.
    Block = 2,
    /// Write a piece of the write cache home.
    Piece = 3,
    /// Mark groups written; one at a time per mount.
    Mark = 4,
    /// Commit: get the group ready, then [`Work::Log`]. One at a time per mount.
    Commit = 5,
    /// An operation another node sent to a metanode, which waits for no
    /// node's writeback.
    Op = 6,
    /// Free a file for another node, which takes its bytes from everybody.
    Reap = 7,
    /// Give up bytes of a file, written back first.
    RevokeRange = 8,
    /// Give up a metadata token but the barrier, its changes committed first.
    /// The group takes no token of others: it leaves out the marks of copies
    /// that missed writes.
    RevokeMeta = 9,
    /// Flush a disk for another node, tell its size, or how a write ended.
    Flush = 10,
    /// Read or write up to [`NSD_SMALL`] bytes for another node.
    NsdSmall = 11,
    /// Read, write or discard more.
    NsdLarge = 12,
    /// Everything else served: lock and open tokens, reports, fences.
    Service = 13,
    /// Replay a failed node's journal, once every server has fenced it off.
    Recover = 14,
    /// Give up the barrier (§9.6), every change committed first, with the
    /// marks. One at a time per mount.
    RevokeBarrier = 15,
    /// The writes and flushes of a commit, by whoever began it.
    Log = 16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u32)]
pub enum Queue {
    /// Never queued.
    None = 0,
    Writeback = 1,
    Io = 2,
    Op = 3,
    Reap = 4,
    Range = 5,
    Service = 6,
    Flush = 7,
    NsdSmall = 8,
    NsdLarge = 9,
    Recovery = 10,
}

pub const WORKS: [Work; 16] = [
    Work::Map,
    Work::Block,
    Work::Piece,
    Work::Mark,
    Work::Commit,
    Work::Op,
    Work::Reap,
    Work::RevokeRange,
    Work::RevokeMeta,
    Work::Flush,
    Work::NsdSmall,
    Work::NsdLarge,
    Work::Service,
    Work::Recover,
    Work::RevokeBarrier,
    Work::Log,
];

/// Bytes of a request on the queue of small ones at most.
pub const NSD_SMALL: u64 = 64 << 10;

impl Work {
    pub fn from_u32(v: u32) -> Option<Self> {
        WORKS.into_iter().find(|w| *w as u32 == v)
    }

    /// A read or write of `size` bytes for another node.
    #[inline]
    pub const fn nsd(size: u64) -> Self {
        if size <= NSD_SMALL {
            Work::NsdSmall
        } else {
            Work::NsdLarge
        }
    }

    /// At most one of a mount is on a worker at a time: such works never fill
    /// a queue.
    pub const fn one_per_mount(self) -> bool {
        matches!(self, Work::Mark | Work::Commit | Work::RevokeBarrier)
    }
}

#[inline]
pub const fn queue(w: Work) -> Queue {
    match w {
        Work::Map | Work::Block => Queue::Writeback,
        Work::Piece | Work::Mark | Work::Commit => Queue::Io,
        Work::Op => Queue::Op,
        // Apart from what it waits for: the writeback of other nodes sends
        // `Op`s here, and they revoke metadata tokens.
        Work::Reap => Queue::Reap,
        Work::RevokeRange => Queue::Range,
        Work::RevokeMeta | Work::RevokeBarrier | Work::Service => Queue::Service,
        // Commits wait for it, and revokes for those.
        Work::Flush => Queue::Flush,
        Work::NsdSmall => Queue::NsdSmall,
        Work::NsdLarge => Queue::NsdLarge,
        // It waits for the fences of other nodes.
        Work::Recover => Queue::Recovery,
        Work::Log => Queue::None,
    }
}

/// Workers of a queue; 0: the kernel's default (1,024).
pub const fn workers(q: Queue) -> u32 {
    match q {
        Queue::Writeback | Queue::NsdSmall => 64,
        Queue::NsdLarge => 32,
        Queue::None
        | Queue::Io
        | Queue::Op
        | Queue::Reap
        | Queue::Range
        | Queue::Service
        | Queue::Flush
        | Queue::Recovery => 0,
    }
}

/// What `w` may wait for while it keeps its worker, on this node or another, but
/// for the barrier: see [`may_wait`].
pub const fn waits_for(w: Work) -> &'static [Work] {
    use Work::{
        Block, Commit, Flush, Log, Map, Mark, NsdLarge, NsdSmall, Op, Piece, RevokeMeta,
        RevokeRange, Service,
    };
    match w {
        Map | Block => &[
            Op, RevokeMeta, Mark, Commit, Log, Piece, Flush, NsdSmall, NsdLarge,
        ],
        // Not for the commit that logged it: see `piece`.
        Piece => &[Flush, NsdSmall, NsdLarge],
        Mark => &[RevokeMeta, Commit, Log, Piece, Flush, NsdSmall, NsdLarge],
        Op => &[
            RevokeMeta, Service, Commit, Log, Piece, Flush, NsdSmall, NsdLarge,
        ],
        // For tokens to mark the copies that missed writes; for the commit before.
        Commit => &[RevokeMeta, Log, Piece, Flush, NsdSmall, NsdLarge],
        Work::Reap => &[
            RevokeRange,
            RevokeMeta,
            Service,
            Commit,
            Log,
            Piece,
            Flush,
            NsdSmall,
            NsdLarge,
        ],
        RevokeRange => &[
            Map, Block, Mark, Op, RevokeMeta, Commit, Log, Piece, Flush, NsdSmall, NsdLarge,
        ],
        RevokeMeta => &[Log, Piece, Flush, NsdSmall, NsdLarge],
        Work::RevokeBarrier => &[Commit, Log, Piece, Flush, NsdSmall, NsdLarge],
        Work::Recover => &[Service, Flush, NsdSmall, NsdLarge],
        Service | Log => &[Flush, NsdSmall, NsdLarge],
        // How a write ended is told once it has.
        Flush => &[NsdSmall, NsdLarge],
        NsdSmall | NsdLarge => &[],
    }
}

/// Whether `w` may wait for `on`. What changes metadata, or records that a copy
/// missed a write, may also wait for another node to give up the barrier. That
/// closes no circle: that node still holds it, so its commit, which the revoke
/// waits for, needs no other to; and a node without the barrier has committed
/// everything, so the tokens this commit asks it for go at once.
pub fn may_wait(w: Work, on: Work) -> bool {
    let changes = matches!(
        w,
        Work::Map
            | Work::Block
            | Work::Piece
            | Work::Mark
            | Work::Commit
            | Work::Op
            | Work::Reap
            | Work::RevokeRange
    );
    waits_for(w).contains(&on) || (changes && on == Work::RevokeBarrier)
}

/// A work that can wait for itself if works are queued by `queue`: through what
/// it waits for, and through the works that may keep every worker from that.
pub fn stuck(queue: impl Fn(Work) -> Queue) -> Option<Work> {
    let needs = |w: Work| {
        let mut n: Vec<Work> = Vec::new();
        for v in waits_for(w) {
            n.push(*v);
            n.extend(
                WORKS
                    .into_iter()
                    .filter(|x| !x.one_per_mount() && queue(*x) == queue(*v)),
            );
        }
        n
    };
    WORKS.into_iter().find(|w| {
        let mut seen: Vec<Work> = Vec::new();
        let mut todo = needs(*w);
        while let Some(v) = todo.pop() {
            if !seen.contains(&v) {
                seen.push(v);
                todo.extend(needs(v));
            }
        }
        seen.contains(w)
    })
}

/// What an operation a node sent here is (`dir_op`).
#[inline]
pub const fn op_work(op: u8) -> Work {
    if op == tess_proto::msg::dir_op::REAP {
        Work::Reap
    } else {
        Work::Op
    }
}

/// What a wait for a logged piece's commit asks: whether that is durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Piece {
    /// Leave the worker, and look again after the next commit: a commit may
    /// wait for older pieces, and those need workers.
    Leave,
    Home,
    /// The mount failed: the replay of the log writes it.
    Lost,
}

/// `durable`: `None` if the mount failed.
#[inline]
pub const fn piece(durable: Option<bool>) -> Piece {
    match durable {
        None => Piece::Lost,
        Some(true) => Piece::Home,
        Some(false) => Piece::Leave,
    }
}

/// Whether a group is mapped by a worker, not by the pass that gathered it:
/// where the file's metanode may map it, so that the groups of a pass are asked
/// for at once.
#[inline]
pub const fn map_apart(ships: bool) -> bool {
    ships
}

/// Whether the worker that wrote the last blocks of a group ends it, instead of
/// [`Work::Mark`], which flushes once for many groups: there is nothing to mark
/// (`unwritten`), a write failed, or the metanode marks it (`shipped`).
#[inline]
pub const fn ends_here(failed: bool, shipped: bool, unwritten: bool) -> bool {
    failed || shipped || !unwritten
}

/// What an operation does that finds no room in the open group of the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Room {
    /// Commit, then try again.
    Commit,
    /// Wait until no commit runs.
    Wait,
    /// Wait until no commit runs and nobody is about to start one.
    WaitStarter,
}

/// `committing`: a commit's I/O runs; `starter`: somebody is about to commit
/// for want of room, `mine`: the caller itself.
#[inline]
pub const fn room(committing: bool, starter: bool, mine: bool) -> Room {
    match (committing || starter, mine) {
        (false, _) => Room::Commit,
        (true, true) => Room::Wait,
        (true, false) => Room::WaitStarter,
    }
}

/// Whether a commit waits for the one that runs. The starter's own does not:
/// others wait for the starter.
#[inline]
pub const fn commit_waits(committing: bool, mine: bool) -> bool {
    committing && !mine
}

/// Whether an operation that needs older pieces home first tries again: one got
/// home since it looked (`seen`, `now` count them), or none is left.
#[inline]
pub const fn drained(seen: u32, now: u32, pending: u32) -> bool {
    seen != now || pending == 0
}

/// Whether an operation holding a `Range` pin (`tess_write_space`,
/// `tess_fallocate`) must drop its pin (and `inode_lock`) before flushing
/// pending orphans (§9.5, §10.4): `pending` means orphans are queued for
/// reaping and `reaped` means this call already flushed once.
#[inline]
pub const fn reap_unpin(pending: bool, reaped: bool) -> bool {
    pending && !reaped
}

// ---- what the kernel did ------------------------------------------------------

/// A step the kernel reports (`tessera_work`). `id` names the work, `task` the
/// thread.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Did {
    Queued {
        work: Work,
        queue: u32,
        id: u64,
    },
    Started {
        work: Work,
        id: u64,
    },
    /// It left its worker to wait, and is queued again.
    Left {
        work: Work,
        id: u64,
    },
    Waits {
        on: Work,
    },
    Goes {
        on: Work,
    },
    Ended {
        work: Work,
        id: u64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrong {
    /// Queued on `queue`, not where it belongs.
    Queue { work: Work, queue: u32 },
    /// `work` keeps a worker and waits for `on`, against [`may_wait`].
    Wait { work: Work, on: Work },
    /// More than [`workers`] at once.
    Workers { work: Work, on: u32 },
    /// Another work than the one the thread runs ends.
    End { work: Work },
}

#[derive(Debug, Clone)]
struct Running {
    work: Work,
    id: u64,
    waits: Vec<(Work, u64)>,
}

/// Checks the steps one node reports against the rules here, in their order.
/// Reports may be missing at the start; lost ones in between need [`Watch::lost`].
#[derive(Debug, Clone, Default)]
pub struct Watch {
    on: BTreeMap<u32, Running>,
    /// Steps checked, by work.
    pub seen: BTreeMap<Work, u64>,
}

impl Watch {
    /// Reports are missing: what ran may have ended.
    pub fn lost(&mut self) {
        self.on.clear();
    }

    fn running(&self, q: Queue) -> u32 {
        let n = self.on.values().filter(|r| queue(r.work) == q).count();
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    pub fn step(&mut self, task: u32, at: u64, did: Did) -> Result<(), Wrong> {
        match did {
            Did::Queued { work, queue: q, .. } => {
                *self.seen.entry(work).or_default() += 1;
                if queue(work) as u32 != q {
                    return Err(Wrong::Queue { work, queue: q });
                }
            }
            Did::Started { work, id } => {
                *self.seen.entry(work).or_default() += 1;
                let waits = Vec::new();
                // (One left over: its end was before the first report.)
                self.on.insert(task, Running { work, id, waits });
                let (on, max) = (self.running(queue(work)), workers(queue(work)));
                if max != 0 && on > max {
                    return Err(Wrong::Workers { work, on });
                }
            }
            Did::Waits { on } => {
                let Some(r) = self.on.get_mut(&task) else {
                    return Ok(()); // an application's thread keeps no worker
                };
                r.waits.push((on, at));
                if !may_wait(r.work, on) {
                    return Err(Wrong::Wait { work: r.work, on });
                }
            }
            Did::Goes { on } => {
                if let Some(r) = self.on.get_mut(&task)
                    && let Some(i) = r.waits.iter().rposition(|w| w.0 == on)
                {
                    r.waits.remove(i);
                }
            }
            Did::Left { work, id } | Did::Ended { work, id } => {
                if let Some(r) = self.on.remove(&task)
                    && (r.work, r.id) != (work, id)
                {
                    return Err(Wrong::End { work });
                }
            }
        }
        Ok(())
    }

    /// What waits on a worker since before `at`: the work, what for, since when.
    pub fn waiting(&self, at: u64) -> impl Iterator<Item = (Work, Work, u64)> + '_ {
        self.on
            .values()
            .flat_map(|r| r.waits.iter().map(|w| (r.work, w.0, w.1)))
            .filter(move |w| w.2 < at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_work_waits_for_itself() {
        assert_eq!(stuck(queue), None);
        // What the revoke of the barrier waits for has it, or changes nothing.
        for w in WORKS {
            assert!(!waits_for(w).contains(&Work::RevokeBarrier), "{w:?}");
        }
        for w in [
            Work::RevokeMeta,
            Work::RevokeBarrier,
            Work::Log,
            Work::Service,
        ] {
            assert!(!may_wait(w, Work::RevokeBarrier), "{w:?}");
        }
        assert!(may_wait(Work::Piece, Work::RevokeBarrier));
    }

    /// As it was up to 1.9.0: each of these alone lets nodes wait for each
    /// other once a queue is full of works that wait.
    #[test]
    fn works_that_wait_keep_off_the_queue_of_what_they_wait_for() {
        for (work, q) in [
            (Work::Reap, Queue::Op),
            (Work::RevokeRange, Queue::Service),
            (Work::Flush, Queue::Service),
            (Work::Recover, Queue::Service),
            (Work::Reap, Queue::Range),
            (Work::Op, Queue::Writeback),
        ] {
            assert!(
                stuck(|w| if w == work { q } else { queue(w) }).is_some(),
                "{work:?} on {q:?}"
            );
        }
    }

    #[test]
    fn numbers_name_works() {
        for w in WORKS {
            assert_eq!(Work::from_u32(w as u32), Some(w));
        }
        assert_eq!(Work::from_u32(0), None);
        assert_eq!(Work::from_u32(17), None);
    }

    #[test]
    fn only_a_reap_waits_for_the_writeback_of_others() {
        use tess_proto::msg::dir_op;
        assert_eq!(op_work(dir_op::REAP), Work::Reap);
        for op in [
            dir_op::FMAP,
            dir_op::FWRITTEN,
            dir_op::COMMIT,
            dir_op::CREATE,
            dir_op::UNLINK,
            dir_op::RENAME,
        ] {
            assert_eq!(op_work(op), Work::Op);
        }
        for w in WORKS {
            let range = waits_for(w).contains(&Work::RevokeRange);
            assert_eq!(range, w == Work::Reap, "{w:?}");
        }
        // A shipped rename on `Op` waiting for `RevokeRange` would close the
        // `Op -> RevokeRange -> Map/Block -> Op` cycle; `Watch` must reject it.
        let mut watch = Watch::default();
        assert_eq!(
            watch.step(
                1,
                0,
                Did::Started {
                    work: Work::Op,
                    id: 1,
                }
            ),
            Ok(())
        );
        assert_eq!(
            watch.step(
                1,
                1,
                Did::Waits {
                    on: Work::RevokeRange,
                }
            ),
            Err(Wrong::Wait {
                work: Work::Op,
                on: Work::RevokeRange,
            })
        );
    }

    #[test]
    fn who_starts_a_commit_waits_for_no_starter() {
        assert_eq!(room(false, false, false), Room::Commit);
        assert_eq!(room(true, false, false), Room::WaitStarter);
        assert_eq!(room(false, true, false), Room::WaitStarter);
        assert_eq!(room(true, true, true), Room::Wait);
        assert!(commit_waits(true, false));
        assert!(!commit_waits(true, true) && !commit_waits(false, false));
    }

    #[test]
    fn a_piece_leaves_its_worker_until_it_is_durable() {
        assert_eq!(piece(Some(false)), Piece::Leave);
        assert_eq!(piece(Some(true)), Piece::Home);
        assert_eq!(piece(None), Piece::Lost);
        assert!(!drained(3, 3, 1));
        assert!(drained(3, 4, 1) && drained(3, 3, 0));
    }

    #[test]
    fn a_group_ends_where_nothing_waits_for_a_flush() {
        assert!(!ends_here(false, false, true));
        assert!(ends_here(true, false, true));
        assert!(ends_here(false, true, true));
        assert!(ends_here(false, false, false));
    }

    #[test]
    fn a_writer_unpins_range_before_reap_flush() {
        assert!(reap_unpin(true, false));
        assert!(!reap_unpin(false, false));
        assert!(!reap_unpin(true, true));
        assert!(!reap_unpin(false, true));
    }

    #[test]
    fn a_watch_tells_what_breaks_the_rules() {
        let mut w = Watch::default();
        let (work, id) = (Work::RevokeRange, 7);
        let q = Queue::Service as u32;
        let queued = |q| Did::Queued { work, queue: q, id };
        assert_eq!(
            w.step(1, 0, queued(q)),
            Err(Wrong::Queue { work, queue: q })
        );
        assert_eq!(w.step(1, 0, queued(Queue::Range as u32)), Ok(()));
        assert_eq!(w.step(2, 1, Did::Started { work, id }), Ok(()));
        assert_eq!(w.step(2, 2, Did::Waits { on: Work::Map }), Ok(()));
        assert_eq!(w.step(9, 2, Did::Waits { on: Work::Reap }), Ok(()));
        assert_eq!(
            w.step(2, 3, Did::Waits { on: Work::Reap }),
            Err(Wrong::Wait {
                work,
                on: Work::Reap
            })
        );
        assert_eq!(w.step(2, 4, Did::Goes { on: Work::Reap }), Ok(()));
        assert_eq!(w.waiting(9).collect::<Vec<_>>(), [(work, Work::Map, 2)]);
        assert_eq!(w.waiting(2).count(), 0);
        assert_eq!(
            w.step(2, 5, Did::Ended { work, id: 8 }),
            Err(Wrong::End { work })
        );
        assert_eq!(w.waiting(9).count(), 0);
    }

    #[test]
    fn a_watch_counts_workers() {
        let mut w = Watch::default();
        let work = Work::NsdLarge;
        for task in 0..32 {
            let id = u64::from(task);
            assert_eq!(w.step(task, 0, Did::Started { work, id }), Ok(()));
        }
        assert_eq!(
            w.step(32, 0, Did::Started { work, id: 32 }),
            Err(Wrong::Workers { work, on: 33 })
        );
        w.lost();
        assert_eq!(w.step(33, 0, Did::Started { work, id: 33 }), Ok(()));
    }
}

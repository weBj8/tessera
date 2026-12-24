//! Caller-local operation context for concurrent `&Fs` execution (§11.2).
//!
//! Multiple threads executing foreground metadata reads and writes on `&Fs`
//! each carry their own [`OpCtx`] so I/O queues, read misses, token misses,
//! snapshot views, and allocation-region spreading seeds never contend on a
//! shared mount-global queue.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

use tess_proto::types::{Mode, TokenKey};

use super::cache::Loc;
use super::ops::IoReq;

/// One unit slice within a (possibly merged) metadata read, carrying its cache
/// tag and continuous-hold token guard so a read whose token was revoked (even
/// if evicted or re-acquired in between) can never install a stale unit (§9.4, §11.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReadPart {
    pub len: u32,
    pub tag: Option<TokenKey>,
    pub guard: Option<(TokenKey, u64)>,
}

impl ReadPart {
    pub(crate) const fn plain(len: u32) -> Self {
        Self {
            len,
            tag: None,
            guard: None,
        }
    }
}

/// Caller-owned handle for an in-flight lockless metadata read started by
/// [`super::Fs::read_begin_concurrent`] and completed by
/// [`super::Fs::read_end_concurrent`] (§11.2).
#[derive(Debug)]
pub struct OpRead {
    pub(crate) unit: Loc,
    pub(crate) read: Loc,
    pub(crate) parts: Vec<ReadPart>,
    pub(crate) start: u64,
}

/// Per-operation state owned by the caller across `Need` / `NeedTok` retries.
/// Pending exactly-once deduplication tag attached to a forwarded mutating
/// `DirOp` so its `DirDedup` ring entry commits atomically in the same
/// metadata transaction as the directory mutation (§9.8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirDedupTag {
    pub req_node: u32,
    pub req_inc: u32,
    pub req_seq: u64,
    /// Reply flags to record on success (for example `DIRR_CREATED` for
    /// `O_CREAT` opens).
    pub flags: u32,
}

#[derive(Debug, Default)]
pub struct OpCtx {
    /// Snapshot id to read through (`None`: live file system, §16.1).
    pub view: Option<u64>,
    /// Optional forwarded `DirOp` deduplication tag to write atomically inside
    /// the mutating namespace transaction (§9.8).
    pub dedup: Option<DirDedupTag>,
    /// Token required by this operation before it can proceed (`FsError::NeedTok`).
    pub want_tok: Option<(TokenKey, Mode)>,
    /// Uncached metadata reads requested by this operation (`loc -> (byte_len, tag_key)`).
    pub(crate) wanted: BTreeMap<Loc, (u32, Option<TokenKey>)>,
    /// I/O requests queued by this operation (reads, zeros, copies, writes).
    pub(crate) queue: VecDeque<IoReq>,
    /// File block ownership for queued writes/zeros (`loc -> (ino, logical)`).
    pub(crate) io_owner: BTreeMap<Loc, (u64, u64)>,
    /// Owner of the last popped I/O.
    pub(crate) cur_owner: Option<(u64, u64)>,
    /// Read unit metadata (`(start_loc, total_len) -> FIFO of part lists`) to
    /// validate guards and split/tag on `fill` without colliding when multiple
    /// reads for the same starting `Loc` of different merged lengths are queued.
    pub(crate) merged: BTreeMap<(Loc, u32), VecDeque<Vec<ReadPart>>>,
    /// Copy-by-copy retry redirects (`copy_loc -> primary_loc`).
    pub(crate) redirect: BTreeMap<Loc, Loc>,
    /// Allocation region spread seed (derived from inode/dir + atomic rotor).
    pub(crate) alloc_seed: u64,
    /// Deferred alloc-map segment lookups for this operation (§10.1).
    pub(crate) seg_wait_want: Vec<(u64, u64)>,
    pub(crate) seg_wait_resolving: bool,
    pub(crate) seg_wait_tried: BTreeSet<(u64, u64)>,
    /// Segment map keys inserted during this operation (forgotten on rollback).
    pub(crate) segs_added: Vec<(u64, u64)>,
    /// Number of optimistic concurrency retries performed by this operation.
    pub retries: u32,
}

impl OpCtx {
    /// Create an empty operation context for the live file system.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create an operation context with an explicit allocation spread seed
    /// (typically the target directory or file inode number).
    pub fn with_seed(seed: u64) -> Self {
        Self {
            alloc_seed: seed,
            ..Self::default()
        }
    }

    /// Create an operation context targeting snapshot `view` (or live if `None`).
    pub fn with_view(view: Option<u64>, seed: u64) -> Self {
        Self {
            view,
            alloc_seed: seed,
            ..Self::default()
        }
    }

    /// Pop the next I/O request queued by this operation.
    pub fn pop_io(&mut self) -> Option<IoReq> {
        let io = self.queue.pop_front()?;
        self.cur_owner = match &io {
            IoReq::Zero { loc, .. } | IoReq::Copy { to: loc, .. } | IoReq::Write { loc, .. } => {
                self.io_owner.remove(loc)
            }
            _ => None,
        };
        Some(io)
    }

    /// Whether this operation has queued I/O pending.
    pub fn has_io(&self) -> bool {
        !self.queue.is_empty()
    }

    /// File block `(ino, logical)` owning the last popped I/O, if any.
    pub fn cur_io_owner(&self) -> Option<(u64, u64)> {
        self.cur_owner
    }

    /// Take the metadata token `(key, mode)` this operation stopped on.
    pub fn take_want_tok(&mut self) -> Option<(TokenKey, Mode)> {
        self.want_tok.take()
    }

    /// Record an uncached read needed by this operation.
    pub(crate) fn want_read(&mut self, loc: Loc, len: u32, key: Option<TokenKey>) {
        self.wanted.insert(loc, (len, key));
    }

    /// Drop any wanted reads falling inside `[at, at + len)`.
    pub(crate) fn unwant_range(&mut self, at: Loc, len: u64) {
        if self.wanted.is_empty() {
            return;
        }
        let end = Loc::new(at.disk, at.off.saturating_add(len));
        let gone: Vec<Loc> = self.wanted.range(at..end).map(|(l, _)| *l).collect();
        for l in gone {
            self.wanted.remove(&l);
        }
    }
}

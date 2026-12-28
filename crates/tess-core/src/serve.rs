//! What an NSD server decides about the requests it runs, and what a client
//! decides about a write whose answer never came (§13.5, §14.4).
//!
//! [`Serving`] is the server's part: the requests under way and the writes
//! their senders settled. The module calls it under a spinlock, for every
//! request, so nothing here allocates but [`Spare::new`]: the caller makes
//! room before it takes the lock.

use alloc::vec::Vec;

use tess_proto::types::{NodeId, TessErr};

use crate::svc::ServeOp;

/// A settled write is refused this long: far longer than a frame stays in a
/// connection's buffers, which a silent connection does not outlive.
pub const REFUSED_KEEP_MS: u64 = 600_000;

const BUCKETS: usize = 64;
const NONE: u32 = u32::MAX;

#[derive(Debug, Clone, Copy)]
struct Active {
    from: NodeId,
    xid: u64,
    generation: u64,
    /// A write or a discard.
    changes: bool,
    used: bool,
    next_free: u32,
}

#[derive(Debug, Clone, Copy)]
struct Refused {
    from: NodeId,
    xid: u64,
    at_ms: u64,
    /// The next of its bucket, or of the free ones.
    next: u32,
}

/// The requests an NSD server has under way, and those it runs no more.
#[derive(Debug, Clone)]
pub struct Serving {
    active: Vec<Active>,
    active_free: u32,
    refused: Vec<Refused>,
    refused_free: u32,
    heads: [u32; BUCKETS],
    generation: u64,
}

/// Memory for a [`Serving`] to grow into, and what it leaves behind.
#[derive(Debug)]
pub struct Spare {
    active: Vec<Active>,
    refused: Vec<Refused>,
}

impl Spare {
    /// Room for twice what `cap` ([`Serving::capacity`]) says; `None` if
    /// there is no memory.
    pub fn new(cap: usize) -> Option<Self> {
        let want = cap.saturating_mul(2).max(BUCKETS);
        let mut s = Self {
            active: Vec::new(),
            refused: Vec::new(),
        };
        s.active.try_reserve_exact(want).ok()?;
        s.refused.try_reserve_exact(want).ok()?;
        Some(s)
    }
}

/// Whether a request changes the disk: only those are settled.
fn changes(op: ServeOp) -> bool {
    matches!(op, ServeOp::Write | ServeOp::Discard)
}

fn bucket(from: NodeId, xid: u64) -> usize {
    let h = (xid ^ (u64::from(from) << 40)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (h >> 58) as usize % BUCKETS
}

impl Default for Serving {
    fn default() -> Self {
        Self::new()
    }
}

impl Serving {
    pub fn new() -> Self {
        Self {
            active: Vec::new(),
            active_free: NONE,
            refused: Vec::new(),
            refused_free: NONE,
            heads: [NONE; BUCKETS],
            generation: 0,
        }
    }

    /// Whether one more request, and one more settled write, fit in.
    pub fn has_room(&self) -> bool {
        (self.active_free != NONE || self.active.len() < self.active.capacity())
            && (self.refused_free != NONE || self.refused.len() < self.refused.capacity())
    }

    pub fn capacity(&self) -> usize {
        self.active.capacity().max(self.refused.capacity())
    }

    /// Move into `s`; it leaves with the old memory, for the caller to free
    /// without the lock. Nothing happens if `s` is no larger (another caller
    /// was first).
    pub fn grow(&mut self, s: &mut Spare) {
        if s.active.capacity() > self.active.capacity() {
            s.active.clear();
            s.active.extend_from_slice(&self.active);
            core::mem::swap(&mut s.active, &mut self.active);
        }
        if s.refused.capacity() > self.refused.capacity() {
            s.refused.clear();
            s.refused.extend_from_slice(&self.refused);
            core::mem::swap(&mut s.refused, &mut self.refused);
        }
    }

    /// Request `xid` of `from` came in. Returns what [`Serving::end`] takes;
    /// an error if it is not to start: its sender settled it, or there is no
    /// room ([`Serving::has_room`]). The sender may send it again as another.
    pub fn begin(&mut self, from: NodeId, xid: u64, op: ServeOp) -> Result<u32, TessErr> {
        if changes(op) && self.is_refused(from, xid) {
            return Err(TessErr::StaleEpoch);
        }
        let a = Active {
            from,
            xid,
            generation: self.generation + 1,
            changes: changes(op),
            used: true,
            next_free: NONE,
        };
        let slot = if let Some(e) = self.active.get_mut(self.active_free as usize) {
            let slot = self.active_free;
            self.active_free = e.next_free;
            *e = a;
            slot
        } else if self.active.len() < self.active.capacity() {
            self.active.push(a);
            self.active.len() as u32 - 1
        } else {
            return Err(TessErr::NoMem);
        };
        self.generation += 1;
        Ok(slot)
    }

    /// The request [`Serving::begin`] gave `slot` for has ended.
    pub fn end(&mut self, slot: u32) {
        if let Some(e) = self.active.get_mut(slot as usize).filter(|e| e.used) {
            e.used = false;
            e.next_free = self.active_free;
            self.active_free = slot;
        }
    }

    fn is_refused(&self, from: NodeId, xid: u64) -> bool {
        let mut i = self.heads.get(bucket(from, xid)).copied().unwrap_or(NONE);
        while let Some(r) = self.refused.get(i as usize) {
            if r.from == from && r.xid == xid {
                return true;
            }
            i = r.next;
        }
        false
    }

    /// `from` settles its write `xid`: from now on it does not start. It has
    /// ended, or never will run, once [`Serving::runs`] is false. False if
    /// there is no room: nothing is settled.
    pub fn refuse(&mut self, from: NodeId, xid: u64, now_ms: u64) -> bool {
        let b = bucket(from, xid);
        // Drop what is old, and the same write asked about before.
        let mut keep = NONE;
        let mut i = self.heads.get(b).copied().unwrap_or(NONE);
        while let Some(r) = self.refused.get_mut(i as usize) {
            let next = r.next;
            let old = now_ms.saturating_sub(r.at_ms) > REFUSED_KEEP_MS;
            if old || (r.from == from && r.xid == xid) {
                r.next = self.refused_free;
                self.refused_free = i;
            } else {
                r.next = keep;
                keep = i;
            }
            i = next;
        }
        let n = Refused {
            from,
            xid,
            at_ms: now_ms,
            next: keep,
        };
        let slot = if let Some(e) = self.refused.get_mut(self.refused_free as usize) {
            let slot = self.refused_free;
            self.refused_free = e.next;
            *e = n;
            slot
        } else if self.refused.len() < self.refused.capacity() {
            self.refused.push(n);
            self.refused.len() as u32 - 1
        } else {
            NONE
        };
        if let Some(h) = self.heads.get_mut(b) {
            *h = if slot == NONE { keep } else { slot };
        }
        slot != NONE
    }

    /// Whether write `xid` of `from` is under way.
    pub fn runs(&self, from: NodeId, xid: u64) -> bool {
        self.active
            .iter()
            .any(|e| e.used && e.changes && e.from == from && e.xid == xid)
    }

    /// The last request that came in, for [`Serving::drained`].
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Whether no request of the nodes `removed` (of any node, if it is
    /// empty) that came in up to `generation` is under way: a view without
    /// them is fenced then (§14.4).
    pub fn drained(&self, removed: &[NodeId], generation: u64) -> bool {
        !self.active.iter().any(|e| {
            e.used
                && e.generation <= generation
                && (removed.is_empty() || removed.contains(&e.from))
        })
    }
}

/// The last view whose removed members can write nothing more through this
/// server (§14.4). Each view that removed somebody is drained by itself, and
/// the drains end in any order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Fences {
    /// Drains that have not ended, of whichever views.
    pending: u32,
    newest: u64,
    fenced: u64,
}

impl Fences {
    pub const fn new() -> Self {
        Self {
            pending: 0,
            newest: 0,
            fenced: 0,
        }
    }

    /// View `epoch` was installed, in the order of the views; `removes`: its
    /// drain follows, and [`Fences::drained`] when that has ended.
    pub fn installed(&mut self, epoch: u64, removes: bool) {
        self.newest = self.newest.max(epoch);
        if removes {
            self.pending += 1;
        }
        self.settle();
    }

    pub fn drained(&mut self) {
        self.pending = self.pending.saturating_sub(1);
        self.settle();
    }

    /// While a drain is left, no later view is fenced either: what it waits
    /// for was sent by a member that view does not have.
    fn settle(&mut self) {
        if self.pending == 0 {
            self.fenced = self.newest;
        }
    }

    pub fn fenced(&self) -> u64 {
        self.fenced
    }
}

/// What a disk's server said when asked whether the view is fenced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceAnswer {
    Fenced,
    /// It serves no such disk. An older server says so before it looks at the
    /// view: that does not tell whether writes to its other disks ended.
    NoDisk,
    /// Not yet, or no answer: ask again.
    NotYet,
}

/// What follows when every server was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceNext {
    Replay,
    /// Replay once the lease of the failed node is over for certain: a server
    /// cannot say.
    AfterLease,
    AskAgain,
}

/// One round of asking the servers of a file system's disks before a journal
/// replay (§14.4). The disks come server by server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FenceRound {
    pub server: NodeId,
    /// The server asked last said something that settles the round for it.
    pub settled: bool,
    /// It was asked, and said `NoDisk` only.
    pub no_disk: bool,
    pub again: bool,
    pub lease: bool,
}

impl FenceRound {
    /// Whether to ask `server` about its next disk; `reachable`: it is in the
    /// view.
    pub fn ask(&mut self, server: NodeId, reachable: bool) -> bool {
        if self.server != server {
            self.lease |= self.no_disk;
            (self.server, self.settled, self.no_disk) = (server, false, false);
        }
        if !reachable {
            (self.lease, self.settled) = (true, true);
        }
        !self.settled
    }

    pub fn answer(&mut self, a: FenceAnswer) {
        self.no_disk = a == FenceAnswer::NoDisk;
        self.settled = !self.no_disk;
        self.again |= a == FenceAnswer::NotYet;
    }

    pub fn next(&self) -> FenceNext {
        if self.again {
            FenceNext::AskAgain
        } else if self.lease || self.no_disk {
            FenceNext::AfterLease
        } else {
            FenceNext::Replay
        }
    }
}

/// Whether a request that arrived with view `req_epoch` (0: not known) runs
/// on a server in view `epoch`, which has its sender as a `member` or not
/// (§14.5). `fenced`: the last view the server drained the removed members'
/// requests for; a question about it ([`ServeOp::Info`]) from a newer view
/// waits (§14.4).
pub fn admit(op: ServeOp, member: bool, epoch: u64, req_epoch: u64, fenced: u64) -> TessErr {
    if !member {
        TessErr::Fenced
    } else if (req_epoch != 0 && req_epoch < epoch) || (op == ServeOp::Info && req_epoch > fenced) {
        TessErr::StaleEpoch
    } else {
        TessErr::Ok
    }
}

/// What to do next about a write of unknown outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettleStep {
    /// It has ended, or never will run.
    Settled,
    /// Ask its server (again).
    Ask,
    /// Stop waiting: it still counts as under way, ask later.
    Later,
}

/// `expelled`: this node was expelled since it sent the write; the servers
/// drain what it sent before anyone else gets its tokens. `server_left`: the
/// server is not in this node's view; it serves nobody before what it runs
/// has ended. `answer`: of the last question, if one was asked. Only "yes"
/// settles the write: a server that does not count this node as a member any
/// more, that is out of memory or stopping may still run it.
pub fn settle_step(
    expelled: bool,
    server_left: bool,
    answer: Option<TessErr>,
    late: bool,
) -> SettleStep {
    if expelled || server_left || answer == Some(TessErr::Ok) {
        SettleStep::Settled
    } else if answer.is_some() && late {
        SettleStep::Later
    } else {
        SettleStep::Ask
    }
}

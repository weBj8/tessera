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
use tess_proto::types::{NodeId, PartMask, TokenKey};

use crate::tok::{epoch_seq_floor, mask_has_shard, shard_of_key};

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

/// The requests a home handled last, by node, inode and lock owner: an older
/// one that arrives late is refused (§11.9), for its node does not wait for it
/// any more, and may have sent others since.
#[derive(Debug, Default)]
pub struct PlockOrder {
    nodes: BTreeMap<NodeId, Handled>,
}

type Handling = BTreeMap<(u64, u64), u64>;

#[derive(Debug, Default)]
struct Handled {
    new: Handling,
    old: Handling,
    /// The latest of those forgotten.
    floor: u64,
}

/// Owners remembered before the oldest are forgotten, twice.
pub const ORDER_KEEP: usize = 32;

impl PlockOrder {
    /// Whether request `xid` for `l` comes after what `node` had handled. Ids
    /// of another boot of the node, 2^32 apart, are not compared.
    pub fn is_new(&self, node: NodeId, l: &Plock, xid: u64) -> bool {
        let Some(h) = self.nodes.get(&node) else {
            return true;
        };
        let k = (l.ino, l.owner);
        let last = h.new.get(&k).or_else(|| h.old.get(&k)).unwrap_or(&h.floor);
        !not_after(xid, *last)
    }

    pub fn handled(&mut self, node: NodeId, l: &Plock, xid: u64) {
        let h = self.nodes.entry(node).or_default();
        if h.new.len() >= ORDER_KEEP {
            let last = h.old.values().copied().max().unwrap_or(0);
            if last != 0 && !not_after(last, h.floor) {
                h.floor = last;
            }
            h.old = core::mem::take(&mut h.new);
        }
        h.new.insert((l.ino, l.owner), xid);
    }

    /// No request of `node` up to `xid` counts any more: the mount that sent
    /// them is gone.
    pub fn void(&mut self, node: NodeId, xid: u64) {
        let h = self.nodes.entry(node).or_default();
        for m in [&mut h.new, &mut h.old] {
            m.retain(|_, x| !not_after(*x, xid));
        }
        if !not_after(xid, h.floor) {
            h.floor = xid;
        }
    }

    /// `node` starts its request ids anew, or is gone.
    pub fn forget(&mut self, node: NodeId) {
        self.nodes.remove(&node);
    }
}

/// Whether request `a` of a node is `b`, or one before it in the same life.
fn not_after(a: u64, b: u64) -> bool {
    b.checked_sub(a).is_some_and(|d| d >> 32 == 0)
}

/// What came of a request to set, clear or test a lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    Granted,
    /// Another owner's lock is in its way.
    Busy,
    /// The home did nothing, and may do it later.
    Refused,
    /// No answer, or none that says what the home did.
    Lost,
    /// As `Lost`, and asking again does not help.
    Failed,
}

/// What a node does about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    Done,
    /// Ask once more.
    Again,
    Conflict,
    /// The home cannot be asked: [`HeldLocks::gave_up`].
    GiveUp,
}

/// The tries of one request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tries {
    /// One of them may have been granted, or may still be.
    pub lost: bool,
    /// How long the home has not said anything of use.
    pub silent_ms: u32,
}

impl Tries {
    /// A try did not get what it asked for (`Granted`: not from a home that
    /// counts). `wait`: for a lock in the way to go; `took_ms`: since the try
    /// before ended, or the first began, for a silent home may take long to be
    /// given up on; `limit_ms`: how long to go on without a home.
    pub fn failed(&mut self, h: Heard, wait: bool, took_ms: u32, limit_ms: u32) -> Next {
        match h {
            Heard::Busy => {
                // None of the tries before was granted, or will be.
                *self = Self::default();
                return if wait { Next::Again } else { Next::Conflict };
            }
            Heard::Refused => {}
            Heard::Granted | Heard::Lost => self.lost = true,
            Heard::Failed => {
                self.lost = true;
                return Next::GiveUp;
            }
        }
        self.silent_ms = self.silent_ms.saturating_add(took_ms);
        if self.silent_ms > limit_ms {
            return Next::GiveUp;
        }
        Next::Again
    }

    /// Whether a signal may end the tries for a lock of `kind`. Not when a
    /// write lock may have become a read lock at the home, and the caller would
    /// take it for a write lock still, unless it is `dying`.
    pub fn may_stop(&self, kind: u8, dying: bool) -> bool {
        kind != plock::UNLOCK && (dying || !(self.lost && kind == plock::READ))
    }
}

/// What the locks of a mount are worth (§11.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// It holds them.
    Holds,
    /// It withdrew or was shut down while its node stays a member: it holds
    /// none any more. After a shutdown it tells the home so; if it withdrew,
    /// the recovery drops them ([`HeldLocks::withdraw`]).
    Releases,
    /// Its node was expelled: the recovery of the node drops them, and the home
    /// takes no request of its last life.
    Gone,
}

/// What to do with a request of a mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// Ask the home.
    Ask,
    /// It is an unlock, done here: the home is told in the background.
    Note,
    Refuse,
}

impl Standing {
    /// `node_expelled`: since the mount began; `stopped`: every operation of
    /// the mount fails; `withdrawn`: it withdrew (§15.5).
    pub fn of(node_expelled: bool, stopped: bool, withdrawn: bool) -> Self {
        if node_expelled {
            Self::Gone
        } else if stopped || withdrawn {
            Self::Releases
        } else {
            Self::Holds
        }
    }

    /// `test`: only asks what is in the way.
    pub fn start(self, stopped: bool, test: bool, kind: u8) -> Start {
        match self {
            Self::Holds => Start::Ask,
            Self::Releases if test && !stopped => Start::Ask,
            Self::Releases if !test && kind == plock::UNLOCK => Start::Note,
            Self::Releases | Self::Gone => Start::Refuse,
        }
    }
}

/// The POSIX locks a mount holds, for its reports to a new lock home (§11.9).
#[derive(Debug, Default)]
pub struct HeldLocks {
    table: PlockTable,
    /// Ranges, as write locks, of which this mount does not know what the
    /// home has for it.
    unsure: PlockTable,
    /// By partition: the grant floor of the last home this mount reported to.
    floors: BTreeMap<usize, u64>,
    /// The mount withdrew: it has no lock, and gets none.
    withdrawn: bool,
}

impl HeldLocks {
    pub fn new() -> Self {
        Self::default()
    }

    /// The locks in the partitions of `mask`, for a home that asks with the
    /// grant floor `min_seq` (§15.2).
    pub fn report(&mut self, mask: PartMask, min_seq: u64) -> Vec<Plock> {
        for i in (0..64).filter(|i| mask_has_shard(mask, *i)) {
            let f = self.floors.entry(i).or_default();
            *f = (*f).max(min_seq);
        }
        self.table.of_node_mask(0, mask)
    }

    /// The mount withdraws (§15.5): its recovery drops its locks at their
    /// homes, and no home may hear of them after it.
    pub fn withdraw(&mut self) {
        self.table = PlockTable::new();
        self.unsure = PlockTable::new();
        self.withdrawn = true;
    }

    /// Every lock held.
    pub fn all(&self) -> Vec<Plock> {
        self.table.of_node(0)
    }

    /// The mount holds none any more ([`Standing::Releases`]): the home has to
    /// be told so of each.
    pub fn release_all(&mut self) {
        for mut l in core::mem::take(&mut self.table).of_node(0) {
            l.kind = plock::WRITE;
            self.unsure.apply(0, &l);
        }
    }

    /// The caller does not ask for `l` any more; `lost`: [`Tries::lost`]. True:
    /// the home has to be told what is held ([`Self::to_settle`]).
    pub fn gave_up(&mut self, l: &Plock, lost: bool) -> bool {
        if self.withdrawn || (!lost && l.kind != plock::UNLOCK) {
            return false;
        }
        // The home may have let others in beside the weaker lock already.
        if l.kind != plock::WRITE {
            for x in self.of_owner(l) {
                let mut x = Plock {
                    start: x.start.max(l.start),
                    end: x.end.min(l.end),
                    ..x
                };
                if x.start <= x.end {
                    x.kind = l.kind;
                    self.table.apply(0, &x);
                }
            }
        }
        let mut u = l.clone();
        u.kind = plock::WRITE;
        self.unsure.apply(0, &u);
        true
    }

    fn of_owner(&self, l: &Plock) -> Vec<Plock> {
        let of = |(_, x): (NodeId, Plock)| (x.owner == l.owner).then_some(x);
        self.table.on(l.ino).into_iter().filter_map(of).collect()
    }

    /// The first inode and lock owner after `after` the home has to be told of.
    pub fn next_unsure(&self, after: Option<(u64, u64)>) -> Option<(u64, u64)> {
        let from = after.map_or(0, |(ino, _)| ino);
        for (&ino, v) in self.unsure.files.range(from..) {
            let mut next = None;
            for (_, l) in v {
                let k = (ino, l.owner);
                if after.is_none_or(|a| k > a) && next.is_none_or(|n| k < n) {
                    next = Some(k);
                }
            }
            if next.is_some() {
                return next;
            }
        }
        None
    }

    /// What to tell the home for `owner` of `ino`: the request that makes it
    /// have the first part of an unsure range as it is held here. It does not
    /// conflict: the home never let anybody in there. None: nothing is left.
    pub fn to_settle(&self, ino: u64, owner: u64) -> Option<Plock> {
        let of = |v: &Vec<(NodeId, Plock)>| {
            let mine = v.iter().filter(|(_, l)| l.owner == owner);
            mine.min_by_key(|(_, l)| l.start).map(|(_, l)| l.clone())
        };
        let mut l = self.unsure.files.get(&ino).and_then(of)?;
        l.kind = plock::UNLOCK;
        let held = self.of_owner(&l).into_iter().filter(|x| x.end >= l.start);
        if let Some(x) = held.min_by_key(|x| x.start) {
            if x.start <= l.start {
                l.end = l.end.min(x.end);
                l.kind = x.kind;
                l.pid = x.pid;
            } else {
                l.end = l.end.min(x.start - 1);
            }
        }
        Some(l)
    }

    /// Whether the home's answer to a request sent at view `view` counts, that
    /// `l` is set (or cleared). False: this mount reported to a later home
    /// since, which does not know of it, and has to be asked.
    #[must_use]
    pub fn answered(&mut self, view: u64, l: &Plock) -> bool {
        let sid = shard_of_key(&TokenKey::Flock { ino: l.ino });
        if self
            .floors
            .get(&sid)
            .is_some_and(|f| epoch_seq_floor(view) < *f)
        {
            return false;
        }
        if self.withdrawn {
            // Granted before, it is dropped with the others.
            return l.kind == plock::UNLOCK;
        }
        self.table.apply(0, l);
        if !self.unsure.is_empty() {
            let mut u = l.clone();
            u.kind = plock::UNLOCK;
            self.unsure.apply(0, &u);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]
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

    const BYTES: u64 = 10;
    const OWNERS: [(NodeId, u64); 4] = [(1, 1), (1, 2), (2, 1), (2, 2)];

    fn at(t: &PlockTable, node: NodeId, owner: u64, b: u64) -> u8 {
        let mine =
            |(n, x): &(NodeId, Plock)| *n == node && x.owner == owner && x.start <= b && b <= x.end;
        t.on(7)
            .iter()
            .find(|l| mine(l))
            .map_or(plock::UNLOCK, |l| l.1.kind)
    }

    /// Two nodes with two owners each, one request of an owner at a time; an
    /// answer may be lost, and a request arrive long after.
    struct World {
        rng: u64,
        xid: u64,
        home: PlockTable,
        order: PlockOrder,
        nodes: [HeldLocks; 2],
        /// What the callers have.
        users: PlockTable,
        late: Vec<(NodeId, u64, Plock)>,
        seen: [u64; 5],
    }

    impl World {
        fn pick(&mut self, n: u64) -> u64 {
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 7;
            self.rng ^= self.rng << 17;
            (self.rng >> 20) % n
        }

        fn serve(&mut self, node: NodeId, xid: u64, l: &Plock) -> Heard {
            if !self.order.is_new(node, l, xid) {
                return Heard::Refused;
            }
            self.order.handled(node, l, xid);
            match self.home.set(node, l) {
                Ok(()) => Heard::Granted,
                Err(_) => Heard::Busy,
            }
        }

        fn some_late(&mut self) {
            if !self.late.is_empty() {
                let i = self.pick(self.late.len() as u64) as usize;
                let (n, x, l) = self.late.swap_remove(i);
                self.seen[0] += u64::from(self.serve(n, x, &l) == Heard::Granted);
            }
        }

        fn send(&mut self, node: NodeId, l: &Plock) -> Heard {
            self.xid += 1;
            let xid = self.xid;
            match self.pick(6) {
                0 => {
                    self.late.push((node, xid, l.clone()));
                    Heard::Lost
                }
                1 => {
                    self.serve(node, xid, l);
                    Heard::Lost
                }
                2 => Heard::Refused,
                _ => self.serve(node, xid, l),
            }
        }

        fn held(&mut self, node: NodeId) -> &mut HeldLocks {
            &mut self.nodes[node as usize - 1]
        }

        fn weaken(&mut self, node: NodeId, l: &Plock) {
            for b in l.start..=l.end {
                if at(&self.users, node, l.owner, b) > l.kind {
                    let mut x = l.clone();
                    (x.start, x.end) = (b, b);
                    self.users.apply(node, &x);
                }
            }
        }

        fn ask(&mut self) {
            let (node, owner) = OWNERS[self.pick(4) as usize];
            let (a, b) = (self.pick(BYTES), self.pick(BYTES));
            let l = lk(owner, self.pick(3) as u8, a.min(b), a.max(b));
            let before = self.users.clone();
            self.weaken(node, &l);
            let mut t = Tries::default();
            loop {
                let h = self.send(node, &l);
                let next = if h == Heard::Granted && self.held(node).answered(1, &l) {
                    Next::Done
                } else {
                    t.failed(h, false, 1, u32::MAX)
                };
                match next {
                    Next::Done => {
                        self.users.apply(node, &l);
                        return;
                    }
                    Next::Conflict => {
                        assert_ne!(l.kind, plock::UNLOCK);
                        // Nothing came of it: the caller has what it had.
                        self.users = before;
                        self.seen[1] += 1;
                        return;
                    }
                    Next::Again => {}
                    Next::GiveUp => panic!(),
                }
                self.check();
                if self.pick(3) == 0 {
                    let settle = self.held(node).gave_up(&l, t.lost);
                    self.seen[2 + usize::from(settle)] += 1;
                    if !settle {
                        assert_ne!(l.kind, plock::UNLOCK, "the home has it still");
                        self.users = before;
                    }
                    return;
                }
                if self.pick(3) == 0 {
                    self.some_late();
                }
            }
        }

        fn settle(&mut self, node: NodeId, ino: u64, owner: u64) {
            let Some(l) = self.held(node).to_settle(ino, owner) else {
                return;
            };
            let h = self.send(node, &l);
            assert_ne!(h, Heard::Busy, "{l:?}");
            if h == Heard::Granted {
                assert!(self.held(node).answered(1, &l));
            }
            self.seen[4] += 1;
        }

        fn check(&self) {
            for (n, l) in self.users.on(7) {
                assert_eq!(self.users.test(n, &l), None);
            }
        }
    }

    #[test]
    fn a_home_has_what_its_nodes_hold_whatever_answers_are_lost() {
        let mut seen = [0; 5];
        for seed in 1..=4_000u64 {
            let mut w = World {
                rng: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15),
                xid: 0,
                home: PlockTable::new(),
                order: PlockOrder::default(),
                nodes: Default::default(),
                users: PlockTable::new(),
                late: Vec::new(),
                seen,
            };
            for _ in 0..30 {
                match w.pick(6) {
                    0 => w.some_late(),
                    1 => {
                        let (n, o) = OWNERS[w.pick(4) as usize];
                        w.settle(n, 7, o);
                    }
                    _ => w.ask(),
                }
                w.check();
            }
            for n in 1..=2 {
                while let Some((ino, owner)) = w.held(n).next_unsure(None) {
                    w.settle(n, ino, owner);
                }
            }
            while !w.late.is_empty() {
                w.some_late();
            }
            for (n, o) in OWNERS {
                for b in 0..BYTES {
                    let has = at(&w.users, n, o, b);
                    assert_eq!(at(&w.home, n, o, b), has, "home, seed {seed}");
                    let kept = at(&w.held(n).table, 0, o, b);
                    assert_eq!(kept, has, "node, seed {seed}");
                }
            }
            seen = w.seen;
        }
        assert!(seen.iter().all(|n| *n > 1_000), "{seen:?}");
    }

    #[test]
    fn only_a_home_that_says_nothing_wears_patience_out() {
        let mut t = Tries::default();
        let mut go = |h, wait| (t.failed(h, wait, 20, 40), t.lost);
        // A lock in the way is waited for however long it takes.
        for _ in 0..10 {
            assert_eq!(go(Heard::Busy, true), (Next::Again, false));
        }
        assert_eq!(go(Heard::Refused, true), (Next::Again, false));
        assert_eq!(go(Heard::Lost, true), (Next::Again, true));
        assert_eq!(go(Heard::Refused, true), (Next::GiveUp, true));
        // It cannot be in the way of a lock granted before.
        assert_eq!(go(Heard::Busy, true), (Next::Again, false));
        assert_eq!(go(Heard::Granted, true), (Next::Again, true));
        assert_eq!(go(Heard::Busy, false), (Next::Conflict, false));
        assert_eq!(go(Heard::Failed, true), (Next::GiveUp, true));
    }

    /// A try that waited out its call counts for as long as it took.
    #[test]
    fn a_silent_home_is_left_after_the_time_and_not_the_tries() {
        let mut t = Tries::default();
        for _ in 0..3 {
            assert_eq!(t.failed(Heard::Lost, true, 60_020, 180_060), Next::Again);
        }
        assert_eq!(t.failed(Heard::Lost, true, 60_020, 180_060), Next::GiveUp);
    }

    #[test]
    fn a_mount_that_stopped_only_lets_go() {
        use Standing::{Gone, Holds, Releases};
        assert_eq!(Standing::of(false, false, false), Holds);
        // Shut down, withdrawn read-only, withdrawn on request.
        for (stopped, withdrawn) in [(true, false), (false, true), (true, true)] {
            assert_eq!(Standing::of(false, stopped, withdrawn), Releases);
            assert_eq!(Standing::of(true, stopped, withdrawn), Gone);
        }
        for kind in [plock::UNLOCK, plock::READ, plock::WRITE] {
            assert_eq!(Holds.start(false, false, kind), Start::Ask);
            assert_eq!(Gone.start(true, false, kind), Start::Refuse);
            let note = kind == plock::UNLOCK;
            let want = if note { Start::Note } else { Start::Refuse };
            assert_eq!(Releases.start(true, false, kind), want);
            assert_eq!(Releases.start(false, false, kind), want);
        }
        // One that serves reads still says what is in the way.
        assert_eq!(Releases.start(false, true, plock::READ), Start::Ask);
        assert_eq!(Releases.start(true, true, plock::READ), Start::Refuse);
    }

    /// Whether the recovery of its withdraw dropped them already or never
    /// comes, and with a request on its way: the home ends with none.
    #[test]
    fn a_mount_that_stopped_leaves_no_lock_at_the_home() {
        for recovered in [false, true] {
            let mut home = PlockTable::new();
            let mut held = HeldLocks::new();
            for (owner, start) in [(1, 0), (1, 20), (2, 40)] {
                let l = lk(owner, plock::WRITE, start, start + 9);
                home.set(1, &l).unwrap();
                assert!(held.answered(1, &l));
            }
            let late = lk(3, plock::READ, 60, 69);
            assert!(held.gave_up(&late, true));
            held.release_all();
            assert!(held.all().is_empty());
            if recovered {
                home.drop_node(1);
                // Another node is there now: an unlock is not in its way.
                home.set(2, &lk(9, plock::WRITE, 0, 9)).unwrap();
            }
            home.apply(1, &late);
            while let Some((ino, owner)) = held.next_unsure(None) {
                let l = held.to_settle(ino, owner).unwrap();
                assert_eq!(l.kind, plock::UNLOCK);
                home.set(1, &l).unwrap();
                assert!(held.answered(1, &l));
            }
            assert!(home.of_node(1).is_empty());
            assert_eq!(home.of_node(2).len(), usize::from(recovered));
        }
    }

    #[test]
    fn a_signal_does_not_leave_a_write_lock_in_doubt() {
        let mut t = Tries::default();
        assert!(t.may_stop(plock::READ, false));
        assert!(!t.may_stop(plock::UNLOCK, true));
        t.lost = true;
        assert!(t.may_stop(plock::WRITE, false));
        assert!(!t.may_stop(plock::READ, false));
        assert!(t.may_stop(plock::READ, true));
    }

    #[test]
    fn a_withdrawn_mount_has_no_lock_and_nothing_to_settle() {
        let mut h = HeldLocks::new();
        let w = |owner| lk(owner, plock::WRITE, 0, 9);
        assert!(h.answered(1, &w(1)));
        assert!(h.gave_up(&w(2), true));
        h.withdraw();
        assert!(!h.answered(1, &w(3)), "granted before");
        assert!(!h.gave_up(&w(3), true));
        assert!(h.answered(1, &lk(1, plock::UNLOCK, 0, 9)));
        assert!(h.report(PartMask::ALL, 0).is_empty());
        assert_eq!(h.next_unsure(None), None);
    }

    /// Requests of a node in its present life, whose ids are lower or higher
    /// than those of the last, of which a word may still arrive.
    #[test]
    fn the_order_of_requests_is_that_of_one_life() {
        const NOW: u64 = 0x1000 << 32;
        for before in [0x3000 << 32, 0x500 << 32] {
            let mut o = PlockOrder::default();
            let l = |owner| lk(owner, plock::WRITE, 0, 9);
            let others = |o: &mut PlockOrder, from: u64| {
                (from..from + 100).for_each(|x| o.handled(3, &l(1000 + x % 100), x));
            };
            o.void(3, before + 7);
            assert!(!o.is_new(3, &l(1), before + 7));
            assert!(o.is_new(3, &l(1), before + 8));
            (0..=ORDER_KEEP as u64).for_each(|i| o.handled(3, &l(9 + i), before + 8 + i));
            assert!(!o.is_new(3, &l(1), before + 7), "nothing is forgotten yet");
            o.handled(3, &l(1), NOW + 9);
            others(&mut o, NOW + 10);
            assert!(
                !o.is_new(3, &l(1), NOW + 8),
                "forgotten, but not that it was"
            );
            o.handled(3, &l(2), NOW + 300);
            o.void(3, NOW + 200);
            assert!(!o.is_new(3, &l(1), NOW + 200));
            assert!(!o.is_new(3, &l(2), NOW + 299), "of the next mount");
            assert!(o.is_new(3, &l(1), NOW + 201));
        }
    }

    #[test]
    fn unsure_owners_are_gone_through_in_order() {
        let mut h = HeldLocks::new();
        for (ino, owner) in [(9, 3), (7, 2), (7, 1), (9, 1)] {
            let l = Plock {
                ino,
                ..lk(owner, plock::WRITE, 0, 9)
            };
            assert!(!h.gave_up(&l, false));
            assert!(h.gave_up(&l, true));
        }
        let mut at = None;
        for k in [(7, 1), (7, 2), (9, 1), (9, 3)] {
            at = h.next_unsure(at);
            assert_eq!(at, Some(k));
        }
        assert_eq!(h.next_unsure(at), None);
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

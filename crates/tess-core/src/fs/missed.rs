//! Missed-update lists (§12.4): which inodes have copies on a disk that
//! missed writes, so a repair of the disk visits only them (GPFS
//! `dataUpdateMiss`/`metaUpdateMiss`).
//!
//! Each log slot's list is the last [`MISSED_BLOCKS`] blocks of its
//! journal file (block type `Mul`): entries `(disk, rgen, ino)`, written
//! by the slot's node only, without tokens, in the commits that carry the
//! writes they describe. A disk's repair generations
//! (`DiskEntry::repair_gen`: started in the high 32 bits, completed in the
//! low 32) make an entry current while its `rgen` is at least the disk's
//! completed generation; a completed repair retires every older entry.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use tess_format::addr::BlockPtr;
use tess_format::block::BlockType;
use tess_format::systab::{
    DirDedupEntry, MissedEntry, decode_table, encode_table, records_per_block,
};

/// Maximum entries kept in each log slot's forwarded `DirOp` idempotency ring (§9.8).
pub const DIR_DEDUP_CAP: usize = 256;

use super::bmap::Create;
use super::cache::Loc;
use super::geo::{MISSED_BLOCKS, sysino};
use super::ops::Fs;
use super::{Ctx, FsError};

/// Where a windowed metadata maintenance step stopped inside an inode (§18.2).
#[derive(Clone, Copy)]
pub struct RepairCursor {
    pub fix: super::bmap::MetaFix,
    pub to: u64,
    pub ino: u64,
    pub next_block: u64,
}

/// Progress saved across a retryable interruption (`Need` / `NeedTok` / ...)
/// inside a single `repair_pass` call; cleared on every normal return.
#[derive(Clone, Copy)]
pub struct RepairResume {
    pub fix: super::bmap::MetaFix,
    pub from: u64,
    pub to: u64,
    pub cur: u64,
    pub done: usize,
    pub copies: u64,
    pub mutated: bool,
}

/// Completed `meta_pass` step waiting for its trailing commit to finish.
#[derive(Clone, Copy)]
pub struct RepairPending {
    pub fix: super::bmap::MetaFix,
    pub from: u64,
    pub to: u64,
    pub ret: (u64, Option<u64>),
    pub mutated: bool,
}

/// Allocated inodes of one inode region cached for the active chunk of a
/// metadata maintenance pass (§18.2).
pub struct RepairRegion {
    pub fix: super::bmap::MetaFix,
    pub to: u64,
    pub region: u32,
    pub inos: Vec<u64>,
}

/// A copy of a data block that missed a write, to be marked stale.
#[derive(Clone, Copy)]
pub struct Mark {
    pub ino: u64,
    pub logical: u64,
    pub at: Loc,
    /// The disk's started repair generation then.
    pub rgen: Option<u32>,
}

impl Mark {
    /// Whether a repair of the disk began since the miss.
    pub fn void(&self, geo: &super::geo::Geometry) -> bool {
        let disk = super::split_disk(self.at.disk).0;
        geo.disk(disk).ok().map(|d| rgens(d.rgen).0) != self.rgen
    }
}

/// Missed-update state of a mount.
#[derive(Default)]
pub struct MissState {
    /// Misses not in this slot's list yet: `(disk, ino)`.
    pub pending: BTreeSet<(u32, u64)>,
    /// This slot's list as it was last written.
    pub list: BTreeSet<MissedEntry>,
    /// `list` holds entries no commit has made durable yet.
    pub unsaved: bool,
    /// This slot's list blocks, read when the journal was opened (a
    /// commit must not need tokens to find them); `None`: no list.
    pub blocks: Option<Vec<(BlockPtr, tess_format::block::Expect)>>,
    /// Inodes a repair of `disk` started as repair generation `sgen`
    /// visits (`None`: every inode), loaded by [`Fs::load_repair_scope`].
    pub scope: Option<(u32, u32, Option<BTreeSet<u64>>)>,
    /// Where a repair step stopped inside an inode (§18.2).
    pub repair_cursor: Option<RepairCursor>,
    /// A repair step's retryable mid-call progress.
    pub repair_resume: Option<RepairResume>,
    /// Completed `meta_pass` step result waiting for its trailing `sync()`
    /// commit to finish.
    pub repair_pending_ret: Option<RepairPending>,
    /// A metadata maintenance chunk's cached allocated inodes of one inode
    /// region, cleared when the chunk ends or the pass changes (§18.2).
    pub repair_region: Option<RepairRegion>,
    /// Recovering disk with unflushed in-place metadata rewrites in the
    /// active repair chunk, flushed once when the chunk ends (§12.7, §18.2).
    pub repair_unflushed: Option<u32>,
    /// Repair windows run, and the most metadata blocks one of them took
    /// (statistics, tests).
    pub repair_windows: u64,
    pub repair_widest: u32,
    /// Repair steps that committed this node's metadata first (tests).
    pub repair_syncs: u64,
    /// Maintenance steps (scrub, repair, move_meta_off, copy changes) that
    /// acquired the global barrier in XW (§9.6, §12.8, §18.2).
    pub barrier_xw_ops: u64,
    /// Pending forwarded `DirOp` dedup tag for the next exclusive `&mut Fs`
    /// mutating namespace call (§9.8).
    pub pending_dedup: Option<super::opctx::DirDedupTag>,
    /// Cached inverted index of snapshot dead-list entries on a disk being
    /// evacuated (`MoveSel::OffDisk`, §18.3).
    pub dead_index: Option<super::snap::DeadIndex>,
}

impl MissState {
    /// Drop all per-chunk / per-step metadata maintenance cursors and caches.
    pub fn clear_repair_step_state(&mut self) {
        self.repair_cursor = None;
        self.repair_resume = None;
        self.repair_pending_ret = None;
        self.repair_region = None;
        self.repair_unflushed = None;
    }
}

/// Started and completed repair generations of a disk.
pub(crate) fn rgens(g: u64) -> (u32, u32) {
    ((g >> 32) as u32, g as u32)
}

impl<L: crate::sync::LockBackend> Ctx<'_, L> {
    /// The list blocks of `slot` with what they are expected to hold;
    /// `None` for a journal without them (made before lists existed: a
    /// repair visits every inode).
    /// `log`: the slot's log blocks, if known (a commit knows its own and
    /// must not wait for the journal table's token).
    pub(super) fn missed_blocks(
        &mut self,
        slot: u16,
        log: Option<u64>,
    ) -> Result<Option<Vec<(BlockPtr, tess_format::block::Expect)>>, FsError> {
        let bs = self.geo.block_size() as u64;
        let log = match log {
            Some(n) => n,
            None => Fs::slot_entry(self, slot)?.size / bs,
        };
        let ino = sysino::JOURNAL_BASE + u64::from(slot);
        let d = self.inode(ino)?;
        if d.size < (log + MISSED_BLOCKS) * bs {
            return Ok(None);
        }
        let mut v = Vec::new();
        for k in 0..MISSED_BLOCKS {
            let Some(m) = self.bmap(ino, log + k, Create::No)? else {
                return Ok(None);
            };
            let exp = self.expect(BlockType::Mul, ino, d.generation, log + k);
            v.push((m.ptr, exp));
        }
        Ok(Some(v))
    }

    /// Entries of `slot`'s list.
    fn missed_entries(&mut self, slot: u16) -> Result<Option<Vec<MissedEntry>>, FsError> {
        let Some(blocks) = self.missed_blocks(slot, None)? else {
            return Ok(None);
        };
        let mut out = Vec::new();
        for (p, exp) in &blocks {
            decode_table::<MissedEntry>(self.block(p, exp)?, &mut |_, e| {
                out.push(e);
                Ok(())
            })?;
        }
        Ok(Some(out))
    }

    /// Whether entry `e` is still current (its disk not repaired since).
    fn missed_current(&self, e: &MissedEntry) -> bool {
        self.geo
            .disk(e.disk)
            .is_ok_and(|d| e.rgen >= rgens(d.rgen).1)
    }

    /// Add `new` misses to this slot's list, dropping retired entries.
    /// Returns the list and whether it changed.
    fn missed_flush(
        &mut self,
        new: &BTreeSet<(u32, u64)>,
        blocks: &[(BlockPtr, tess_format::block::Expect)],
    ) -> Result<(BTreeSet<MissedEntry>, bool), FsError> {
        let slot = self.slot;
        let mut set: BTreeSet<MissedEntry> = BTreeSet::new();
        for (p, exp) in blocks {
            decode_table::<MissedEntry>(self.block(p, exp)?, &mut |_, e| {
                set.insert(e);
                Ok(())
            })?;
        }
        let before = set.clone();
        // Plain loops, not `retain`: its monomorphized names are too long
        // for objtool in the module build.
        let stale: Vec<MissedEntry> = set
            .iter()
            .filter(|e| !self.missed_current(e))
            .copied()
            .collect();
        for e in &stale {
            set.remove(e);
        }
        let jino = sysino::JOURNAL_BASE + u64::from(slot);
        let mut add: BTreeSet<(u32, u64)> = new.clone();
        // This node's journal (its log pages and this list) misses the
        // down disks it has copies on (its blocks are placed alike: the
        // list's tells).
        for (p, _) in blocks {
            for (_, a) in p.replicas() {
                if self.alloc.is_down_not_recovering(a.disk) {
                    add.insert((a.disk, jino));
                }
            }
        }
        for (disk, ino) in add {
            let Ok(d) = self.geo.disk(disk) else {
                continue;
            };
            let rgen = rgens(d.rgen).0;
            // Already listed (or the whole disk is).
            if set.contains(&MissedEntry { disk, rgen, ino })
                || set.contains(&MissedEntry { disk, rgen, ino: 0 })
            {
                continue;
            }
            set.insert(MissedEntry { disk, rgen, ino });
        }
        let per = records_per_block::<MissedEntry>(
            tess_format::block::payload_range(self.geo.block_size())?.len(),
        );
        let cap = per * blocks.len();
        // Full: the disk with the most entries is listed whole (inode 0).
        while set.len() > cap {
            let mut count: BTreeMap<u32, usize> = BTreeMap::new();
            for e in &set {
                *count.entry(e.disk).or_default() += 1;
            }
            let Some((&disk, _)) = count.iter().max_by_key(|(_, n)| **n) else {
                break;
            };
            let rgen = self.geo.disk(disk).map_or(0, |d| rgens(d.rgen).0);
            let on: Vec<MissedEntry> = set.iter().filter(|e| e.disk == disk).copied().collect();
            for e in &on {
                set.remove(e);
            }
            set.insert(MissedEntry { disk, rgen, ino: 0 });
        }
        if set == before {
            return Ok((set, false));
        }
        let all: Vec<MissedEntry> = set.iter().copied().collect();
        for (i, (p, exp)) in blocks.iter().enumerate() {
            let part: Vec<MissedEntry> = all.iter().skip(i * per).take(per).copied().collect();
            self.block_mut(p, exp, |pl| Ok(encode_table(pl, part.iter())?))?;
        }
        Ok((set, true))
    }

    /// The inodes on any slot's list with a current entry for `disk`;
    /// `None`: every inode. Under the barrier in `XW` (every node has
    /// committed its list).
    fn missed_scope(&mut self, disk: u32) -> Result<Option<BTreeSet<u64>>, FsError> {
        let mut out = BTreeSet::new();
        for slot in 0..self.geo.log_slots as u16 {
            let Some(v) = self.missed_entries(slot)? else {
                return Ok(None);
            };
            for e in v {
                if e.disk != disk || !self.missed_current(&e) {
                    continue;
                }
                if e.ino == 0 {
                    return Ok(None);
                }
                out.insert(e.ino);
            }
        }
        Ok(Some(out))
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// Repair windows this mount ran (one transaction each) and the most
    /// metadata blocks one took (tests).
    pub fn repair_windows(&self) -> (u64, u32) {
        (self.miss.repair_windows, self.miss.repair_widest)
    }

    /// Repair steps that committed this node's metadata first (tests).
    pub fn repair_syncs(&self) -> u64 {
        self.miss.repair_syncs
    }

    /// Maintenance steps that required the global barrier in XW (§9.6).
    pub fn barrier_xw_ops(&self) -> u64 {
        self.miss.barrier_xw_ops
    }

    /// Dead-list entries scanned to build/refresh the cached `OffDisk` dead-list
    /// index (tests, §18.3).
    pub fn dead_index_scanned(&self) -> u64 {
        self.miss.dead_index.as_ref().map_or(0, |i| i.scanned)
    }

    pub(super) fn note_barrier_xw(&mut self) {
        self.miss.barrier_xw_ops += 1;
    }

    /// Misses not written to this slot's list yet (tests).
    pub fn pending_misses(&self) -> usize {
        self.miss.pending.len()
    }

    /// Inode `ino` has a copy on every down disk that missed a write.
    pub(super) fn miss_on_down(&mut self, ino: u64) {
        for d in self.alloc.down_snapshot() {
            self.miss.pending.insert((d, ino));
        }
    }

    /// A copy at `at` of a unit with no known owner missed a write (a
    /// metadata write failed on a disk being repaired): its next repair
    /// visits every inode.
    pub(super) fn miss_unknown(&mut self, at: Loc, len: u64) {
        // The units written are still cached (written by a commit of this
        // node): their owners. Every inode only if none is.
        let owners: Vec<u64> = self
            .cache
            .units_with_copy_in(at, len)
            .into_iter()
            .map(|(data, kind)| unit_owner(&data, kind))
            .collect();
        if owners.is_empty() {
            self.miss_at(at, 0);
        }
        for o in owners {
            self.miss_at(at, o);
        }
    }

    /// Copy `at` of a block of `ino` missed a write.
    pub(super) fn miss_at(&mut self, at: Loc, ino: u64) {
        let disk = super::split_disk(at.disk).0;
        self.miss.pending.insert((disk, ino));
    }

    /// The owners of dirty units with a copy on a down disk (their writes
    /// at this commit miss it), or with fewer copies than metadata gets
    /// (allocated while a disk was down: the repair adds the missing
    /// ones).
    pub(super) fn miss_dirty(&mut self) {
        if !self.alloc.has_down() {
            return;
        }
        let want = self.geometry().map_or(1, |g| usize::from(g.repl_meta));
        let down: Vec<u32> = self
            .alloc
            .down_snapshot()
            .into_iter()
            .filter(|d| self.alloc.is_down_not_recovering(*d))
            .collect();
        let mut v = Vec::new();
        for u in self.cache.dirty() {
            let mut on: Vec<u32> = Vec::new();
            for l in core::iter::once(&u.loc).chain(u.alt.iter()) {
                let d = super::split_disk(l.disk).0;
                if down.contains(&d) {
                    on.push(d);
                }
            }
            if 1 + u.alt.iter().count() < want {
                on.extend(down.iter().copied());
            }
            if on.is_empty() {
                continue;
            }
            let owner = unit_owner(u.data, u.kind);
            for d in on {
                v.push((d, owner));
            }
        }
        self.miss.pending.extend(v);
    }

    /// The images a replay writes with a copy on a down disk (§12.4):
    /// recorded on the replayed slot's list.
    pub(super) fn miss_replay(
        &mut self,
        ios: &[super::IoReq],
        data_owners: &BTreeMap<super::cache::Loc, u64>,
    ) {
        if !self.alloc.has_down() {
            return;
        }
        for r in ios {
            if let super::IoReq::Write { loc, data, alt } = r {
                for l in core::iter::once(loc).chain(alt.iter()) {
                    let d = super::split_disk(l.disk).0;
                    if self.alloc.is_down(d) {
                        // Logged file data (§8.6) is its file's; a block
                        // image names its owner.
                        let o = data_owners
                            .get(loc)
                            .copied()
                            .unwrap_or_else(|| unit_owner(data, 0));
                        self.miss.pending.insert((d, o));
                    }
                }
            }
        }
    }

    /// Write pending misses into this slot's list (before a commit seals
    /// the dirty units: the list goes in the same commit).
    pub(super) fn miss_flush(&mut self) -> Result<(), FsError> {
        // Nothing missed: nothing to write. (A commit inside a revoke may
        // run without the barrier token, which any transaction needs.)
        if self.miss.pending.is_empty() {
            return Ok(());
        }
        // Without the barrier (it was taken away, every change committed
        // then), misses reported since (failed writes) wait for the next
        // commit that holds it.
        if !self.holds_barrier() {
            return Ok(());
        }
        if self.is_read_only() {
            return Ok(());
        }
        let Some(blocks) = self.miss.blocks.clone() else {
            self.miss.pending.clear();
            return Ok(());
        };
        let pending = core::mem::take(&mut self.miss.pending);
        match self.run_untracked(|c| c.missed_flush(&pending, &blocks)) {
            Ok((list, changed)) => {
                self.miss.list = list;
                self.miss.unsaved |= changed;
                Ok(())
            }
            Err(e) => {
                self.miss.pending = pending;
                Err(e)
            }
        }
    }

    /// Hold the barrier for the misses recorded next, in the same hold of
    /// the mount lock. A repair begins and reads the lists under the barrier
    /// in `XW`: a miss recorded without it is on no list then, and nothing
    /// tells this node of the repair (§12.4).
    pub fn miss_begin(&mut self) -> Result<(), FsError> {
        // One being taken away will do: it goes with every miss listed.
        if self.holds_barrier() {
            return Ok(());
        }
        // Untracked: a commit might wait for the very write that missed.
        self.run_untracked(|c| c.need(super::ops::barrier_key(), tess_proto::types::Mode::Ro))
    }

    /// Whether a miss is on no list yet: the barrier cannot go.
    pub(super) fn miss_unlisted(&self) -> bool {
        self.miss.blocks.is_some()
            && !self.is_read_only()
            && (self.miss.unsaved
                || self.miss.pending.iter().any(|&(disk, ino)| {
                    let rgen = self.started_gen(disk).unwrap_or(0);
                    ![ino, 0]
                        .iter()
                        .any(|&ino| self.miss.list.contains(&MissedEntry { disk, rgen, ino }))
                }))
    }

    /// What this node knows of inode `ino`'s misses (tests): the disks not on
    /// its list yet, those of copies to mark stale in the order missed, and
    /// those listed.
    pub fn miss_view(&self, ino: u64) -> (BTreeSet<u32>, Vec<u32>, BTreeSet<u32>) {
        let on = |disk: u32| {
            let rgen = self.started_gen(disk).unwrap_or(0);
            [ino, 0]
                .iter()
                .any(|&ino| self.miss.list.contains(&MissedEntry { disk, rgen, ino }))
        };
        let disks = |v: &mut dyn Iterator<Item = (u32, u64)>, want: bool| {
            v.filter(|&(d, i)| (i == ino || i == 0) && on(d) == want)
                .map(|(d, _)| d)
                .collect()
        };
        let pending = disks(&mut self.miss.pending.iter().copied(), false);
        let listed = disks(&mut self.miss.list.iter().map(|e| (e.disk, e.ino)), true);
        let mut marks = Vec::new();
        for m in self.marks_due() {
            if m.ino == ino && !marks.contains(&m.at.disk) {
                marks.push(m.at.disk);
            }
        }
        (pending, marks, listed)
    }

    /// Every slot's list as this mount reads it (tests).
    pub fn missed_lists(&mut self) -> Result<Vec<MissedEntry>, FsError> {
        self.ready()?;
        self.run(|c| {
            let mut out = Vec::new();
            for slot in 0..c.geo.log_slots as u16 {
                out.extend(c.missed_entries(slot)?.unwrap_or_default());
            }
            Ok(out)
        })
    }

    /// Load the inodes a repair of `disk` visits (§12.7). Under the
    /// barrier in `XW`: the other slots' lists are read past the cache.
    pub fn load_repair_scope(&mut self, disk: u32) -> Result<bool, FsError> {
        self.ready()?;
        let sgen = self.started_gen(disk).ok_or(FsError::Inval)?;
        // Loaded for this repair already (every chunk of the job asks).
        if let Some((d, g, s)) = &self.miss.scope
            && *d == disk
            && *g == sgen
        {
            return Ok(s.is_none());
        }
        if !self.miss_forgot {
            self.forget_lists()?;
            self.miss_forgot = true;
        }
        let r = self.run(|c| {
            if c.locks.is_enabled() {
                c.need(super::ops::barrier_key(), tess_proto::types::Mode::Xw)?;
            }
            c.missed_scope(disk)
        });
        let s = r?;
        self.miss_forgot = false;
        let full = s.is_none();
        self.miss.scope = Some((disk, sgen, s));
        self.miss.clear_repair_step_state();
        Ok(full)
    }

    /// Drop cached list blocks of other slots (their nodes write them
    /// without tokens).
    fn forget_lists(&mut self) -> Result<(), FsError> {
        let own = self.slot;
        let slots = self.geometry().map_or(0, |g| g.log_slots) as u16;
        let mut locs = Vec::new();
        for s in 0..slots {
            if s == own {
                continue;
            }
            let r = self.run(|c| c.missed_blocks(s, None));
            if let Ok(Some(v)) = r {
                for (p, _) in v {
                    for (_, a) in p.replicas() {
                        if let Some(g) = self.geometry()
                            && let Ok(off) = g.byte_off(*a)
                        {
                            locs.push(Loc::new(a.disk, off));
                        }
                    }
                }
            }
        }
        for l in locs {
            self.cache.forget(l);
        }
        Ok(())
    }

    /// The inodes a repair of `disk` visits (`None`: every inode, or no
    /// scope loaded).
    pub(super) fn repair_scope(&self, disk: u32) -> Option<BTreeSet<u64>> {
        let sgen = self.started_gen(disk)?;
        match &self.miss.scope {
            Some((d, g, Some(set))) if *d == disk && *g == sgen => Some(set.clone()),
            _ => None,
        }
    }

    pub(super) fn started_gen(&self, disk: u32) -> Option<u32> {
        self.geometry()?.disk(disk).ok().map(|d| rgens(d.rgen).0)
    }

    /// Allocated inodes in `from..to` a repair of `disk` visits (at most
    /// `max`), windowed like [`Fs::inodes_from_window`] when no missed
    /// scope is loaded (§12.7).
    pub fn repair_inodes_window(
        &mut self,
        disk: u32,
        from: u64,
        to: u64,
        max: usize,
    ) -> Result<(Vec<u64>, Option<u64>), FsError> {
        match self.repair_scope(disk) {
            Some(set) => {
                let from = from.max(sysino::FIRST_USER);
                if max == 0 || from >= to {
                    return Ok((Vec::new(), None));
                }
                let mut it = set.range(from..to);
                let out: Vec<u64> = it.by_ref().take(max).copied().collect();
                let next = if it.next().is_some() {
                    out.last()
                        .and_then(|i| i.checked_add(1))
                        .filter(|&nx| nx < to)
                } else {
                    None
                };
                Ok((out, next))
            }
            None => self.inodes_from_window(from, to, max),
        }
    }

    /// Allocated inodes from `from` a repair of `disk` visits, at most
    /// `max` (the data part of a repair job, §12.7).
    pub fn repair_inodes_from(
        &mut self,
        disk: u32,
        from: u64,
        max: usize,
    ) -> Result<Vec<u64>, FsError> {
        match self.repair_scope(disk) {
            Some(set) => {
                let from = from.max(sysino::FIRST_USER);
                Ok(set.range(from..).take(max).copied().collect())
            }
            None => self.inodes_from(from, max),
        }
    }

    /// A repair of `disk` that visits every inode instead ([`Fs::load_repair_scope`]).
    /// Under the barrier in `XW` too: the node then has the view of the one
    /// that began the repair, and writes to the disk.
    pub fn repair_every_inode(&mut self, disk: u32) -> Result<(), FsError> {
        self.ready()?;
        self.run(|c| {
            if c.locks.is_enabled() {
                c.need(super::ops::barrier_key(), tess_proto::types::Mode::Xw)?;
            }
            Ok(())
        })?;
        let sgen = self.started_gen(disk).ok_or(FsError::Inval)?;
        if !matches!(self.miss.scope, Some((d, g, None)) if d == disk && g == sgen) {
            self.miss.scope = Some((disk, sgen, None));
            self.miss.clear_repair_step_state();
        }
        Ok(())
    }

    /// Start (`done` false) or complete a repair of disk `index`: raise
    /// its started repair generation, or set the completed one to it
    /// (retiring older entries). Under the barrier in `XW`. `Busy` unless
    /// the disk is recovering here (a repair begun while this node still
    /// skips the disk would retire the misses to come), or, to complete
    /// one, up.
    pub fn repair_gen(&mut self, index: u32, done: bool) -> Result<(), FsError> {
        self.ready()?;
        let refuse = if done {
            self.alloc.is_down_not_recovering(index)
        } else {
            !self.alloc.is_recovering(index)
        };
        if refuse {
            return Err(FsError::Busy);
        }
        // From the generations this mount knows (updated once committed):
        // retries after a missing read set the same value.
        let g = self.geometry().ok_or(FsError::Stale)?.disk(index)?.rgen;
        let (s, c) = rgens(g);
        let (s, c) = if done { (s, s) } else { (s.wrapping_add(1), c) };
        let v = (u64::from(s) << 32) | u64::from(c);
        self.change_disk_entry(index, |e| e.repair_gen = v)?;
        if done {
            self.miss.scope = None;
            self.miss.clear_repair_step_state();
        }
        Ok(())
    }
}

impl<L: crate::sync::LockBackend> Ctx<'_, L> {
    /// Write `entry` into this slot's fixed-size `BlockType::DirDedup`
    /// idempotency ring (`log + MISSED_BLOCKS` of `JOURNAL_BASE + slot`, §9.8)
    /// inside the caller's active transaction so the directory mutation and
    /// its dedup record commit atomically in the same journal commit group.
    #[inline(never)]
    pub(super) fn dirop_record_in(
        &mut self,
        log_blocks: Option<u64>,
        entry: DirDedupEntry,
    ) -> Result<(BlockPtr, tess_format::block::Expect), FsError> {
        let bs = self.geo.block_size() as u64;
        let log = match log_blocks {
            Some(n) => n,
            None => Fs::slot_entry(self, self.slot)?.size / bs,
        };
        let jino = sysino::JOURNAL_BASE + u64::from(self.slot);
        let lb = log + MISSED_BLOCKS;
        let d = self.inode(jino)?;
        let (p, exp, existed) = if let Some(m) = self.bmap(jino, lb, Create::No)? {
            let exp = self.expect(BlockType::DirDedup, jino, d.generation, lb);
            (m.ptr, exp, true)
        } else {
            let m = self.bmap(jino, lb, Create::Meta)?.ok_or(FsError::Corrupt)?;
            let mut d2 = self.inode(jino)?;
            let need_size = (lb + 1) * bs;
            if d2.size < need_size {
                d2.size = need_size;
                self.put_inode(jino, &d2)?;
            }
            let exp = self.expect(BlockType::DirDedup, jino, d2.generation, lb);
            self.new_block(&m.ptr, &exp, 0, |pl| {
                encode_table::<DirDedupEntry>(pl, core::iter::empty())?;
                Ok(())
            })?;
            (m.ptr, exp, false)
        };
        let mut ring: Vec<DirDedupEntry> = Vec::new();
        if existed {
            decode_table::<DirDedupEntry>(self.block(&p, &exp)?, &mut |_, e| {
                ring.push(e);
                Ok(())
            })?;
        }
        let key = (entry.req_node, entry.req_inc, entry.req_seq);
        if let Some(pos) = ring
            .iter()
            .position(|e| (e.req_node, e.req_inc, e.req_seq) == key)
        {
            ring.remove(pos);
        }
        ring.push(entry);
        while ring.len() > DIR_DEDUP_CAP {
            ring.remove(0);
        }
        self.block_mut(&p, &exp, |pl| {
            encode_table(pl, ring.iter())?;
            Ok(())
        })?;
        Ok((p, exp))
    }

    /// Record a forwarded mutating `DirOp` outcome inside the current
    /// transaction when `level15` is enabled and `tag` is present (§9.8, §18.4).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn record_dedup(
        &mut self,
        level15: bool,
        log_blocks: Option<u64>,
        tag: Option<super::opctx::DirDedupTag>,
        dir: u64,
        ino: u64,
        other_ino: u64,
        extra_flags: u32,
    ) -> Result<(), FsError> {
        if !level15 {
            return Ok(());
        }
        let Some(t) = tag else {
            return Ok(());
        };
        if t.req_node == 0 || t.req_seq == 0 {
            return Ok(());
        }
        let entry = DirDedupEntry {
            req_node: t.req_node,
            req_inc: t.req_inc,
            req_seq: t.req_seq,
            dir,
            err: 0,
            flags: t.flags | extra_flags,
            ino,
            other_ino,
        };
        let _ = self.dirop_record_in(log_blocks, entry)?;
        Ok(())
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// Record the outcome of a forwarded mutating `DirOp` in this slot's
    /// fixed-size idempotency ring (`BlockType::DirDedup` at `log + MISSED_BLOCKS`
    /// of `JOURNAL_BASE + slot`, §9.8). Gated on feature level 15+.
    pub fn dirop_record(&mut self, entry: DirDedupEntry) -> Result<(), FsError> {
        self.ready()?;
        if !self.level15_allowed || entry.req_node == 0 || entry.req_seq == 0 {
            return Ok(());
        }
        let log_blocks = self.dedup_log_blocks();
        let _ = self.run(|c| c.dirop_record_in(log_blocks, entry))?;
        Ok(())
    }

    /// Look up `(req_node, req_inc, req_seq)` in this node's idempotency ring
    /// and, when `scan_all_slots` is true (on a retry after transient error or
    /// metanode failover), across every log slot's persisted `DirDedup` block
    /// (§9.8). Returns `Some(entry)` if the operation already committed.
    pub fn dirop_lookup(
        &mut self,
        req_node: u32,
        req_inc: u32,
        req_seq: u64,
        scan_all_slots: bool,
    ) -> Result<Option<DirDedupEntry>, FsError> {
        self.ready()?;
        if !self.level15_allowed || req_node == 0 || req_seq == 0 {
            return Ok(None);
        }
        let key = (req_node, req_inc, req_seq);
        let n_slots = self.geometry().ok_or(FsError::Stale)?.log_slots as u16;
        let my_slot = self.slot;
        let log_blocks = self.dedup_log_blocks();
        let slots: Vec<u16> = if scan_all_slots {
            (0..n_slots).collect()
        } else {
            alloc::vec![my_slot]
        };
        let mut foreign_locs = Vec::new();
        let res = self.run(|c| {
            let bs = c.geo.block_size() as u64;
            let mut found = None;
            for s in slots {
                let jino = sysino::JOURNAL_BASE + u64::from(s);
                let d = match c.inode(jino) {
                    Ok(d) => d,
                    Err(e @ (FsError::Need | FsError::NeedTok)) => return Err(e),
                    Err(_) => continue,
                };
                let log = if s == my_slot
                    && let Some(lb) = log_blocks
                {
                    lb
                } else {
                    Fs::slot_entry(c, s)?.size / bs
                };
                let lb = log + MISSED_BLOCKS;
                if d.size < (lb + 1) * bs {
                    continue;
                }
                if s != my_slot && d.levels > 0 {
                    let per = tess_format::inode::ptrs_per_ind(c.geo.block_size());
                    let tail = tess_format::inode::tail_ptr_count(c.geo.inode_size, d.xattr_len);
                    if let Some((path, _)) = tess_format::inode::ptr_path(lb, d.levels, tail, per)
                        && let Some(&top) = path.first()
                        && let Ok(rec) = c.rec(jino)
                        && let Ok(ptr) = tess_format::inode::tail_ptr(rec, d.xattr_len, top)
                        && !ptr.is_hole()
                    {
                        for (_, a) in ptr.replicas() {
                            if let Ok(loc) = c.loc(*a) {
                                foreign_locs.push(loc);
                            }
                        }
                    }
                }
                let Some(m) = c.bmap(jino, lb, Create::No)? else {
                    continue;
                };
                let exp = c.expect(BlockType::DirDedup, jino, d.generation, lb);
                let pl = c.block(&m.ptr, &exp)?;
                let mut hit = None;
                decode_table::<DirDedupEntry>(pl, &mut |_, e| {
                    if (e.req_node, e.req_inc, e.req_seq) == key {
                        hit = Some(e);
                    }
                    Ok(())
                })?;
                if s != my_slot {
                    for (_, a) in m.ptr.replicas() {
                        if let Ok(loc) = c.loc(*a) {
                            foreign_locs.push(loc);
                        }
                    }
                }
                if hit.is_some() {
                    found = hit;
                    break;
                }
            }
            Ok(found)
        });
        if !matches!(res, Err(FsError::Need | FsError::NeedTok)) {
            for loc in foreign_locs {
                self.cache.forget(loc);
            }
        }
        res
    }
}

/// Owner of a metadata unit: the inode its block header names; units
/// without a header are inode records (the inode file).
fn unit_owner(data: &[u8], _kind: u16) -> u64 {
    tess_format::block::peek(data).map_or(sysino::INODE_FILE, |p| p.owner_ino)
}

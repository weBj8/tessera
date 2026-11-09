//! Block and inode allocation (§7.7, §10.1, §7.5).
//!
//! Blocks are allocated as whole blocks from the regions this node uses,
//! striping across disks round-robin. Freed blocks are quarantined until
//! the journal holding the free is durable, so they are never reused
//! before the free could be replayed (§7.7).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use tess_format::addr::{BlockPtr, DiskAddr};
use tess_format::block::BlockType;
use tess_format::inomap::{INOS_PER_REGION, InoMap, InoMapRef, InoState};
use tess_format::region::{Segment, SegmentRef};

use super::bmap::Create;
use super::geo::{Use, sysino};
use super::{Ctx, FsError};

/// Free blocks only operations that free space may take (§10.6), as this
/// node counts them.
pub const RESERVE_BLOCKS: u64 = 64;

/// What [`Ctx::count_free`] counted.
#[derive(Debug, Default)]
pub struct Counted {
    pub free: u64,
    pub segs: Vec<tess_proto::msg::AllocSeg>,
    pub inos: Vec<(u32, u32)>,
}

/// A count of the maps in progress ([`Ctx::count_free`]): what it counted
/// so far, kept up to date by the operations applied meanwhile.
#[derive(Debug, Default)]
pub struct Partial {
    segs: BTreeMap<(u32, u32), u32>,
    inos: BTreeMap<u32, u32>,
}

/// Saved allocation cursors.
pub struct Cursor {
    next_region: usize,
    next_disk: usize,
    hint: BTreeMap<(u32, u32), u64>,
    ino_hint: BTreeMap<u32, u64>,
    ino_unit: BTreeMap<u32, u64>,
}

#[derive(Debug, Default)]
pub struct AllocState {
    /// Block regions in preference order.
    pub regions: Vec<u32>,
    /// Inode regions in preference order.
    pub ino_regions: Vec<u32>,
    next_region: usize,
    next_disk: usize,
    /// Next block to try per (region, disk).
    hint: BTreeMap<(u32, u32), u64>,
    /// Next inode to try per inode region (the search wraps around).
    pub ino_hint: BTreeMap<u32, u64>,
    /// Per node the inodes are for (by its position, see
    /// [`region_order`]): the next inode of the record unit last given to
    /// it. A unit holds the records of one node's files only, so no
    /// node's stat or unlink takes the record token from a node working
    /// on another file of the unit.
    pub ino_unit: BTreeMap<u32, u64>,
    /// This node's position among the `n_nodes` configured nodes (its
    /// log slot).
    pub node_pos: u32,
    pub n_nodes: u32,
    /// `(disk, block)` freed since the last durable journal commit.
    quarantine: BTreeSet<(u32, u64)>,
    /// Blocks freed by a commit whose I/O runs on
    /// ([`super::ops::Fs::sync_begin`]): reusable once it is durable.
    committing: BTreeSet<(u32, u64)>,
    /// Free blocks, from the mount-time scan plus committed changes.
    pub free_blocks: u64,
    /// The operation running frees space (unlink, truncate, punch): it
    /// may use the reserve (§10.6).
    pub freeing: bool,
    /// Disks that are down (their NSDs, §6.4): nothing new goes to them,
    /// so a block's copies land on disks that can be written now.
    pub down: BTreeSet<u32>,
    /// Of `down`, those being repaired (written, not read, §12.7): the
    /// repair may put missing copies there.
    pub recovering: BTreeSet<u32>,
    /// Block pointers and generations of alloc map segments by `(map
    /// inode, logical)`, filled at mount (the free count reads every
    /// segment): an allocation inside a block map walk (an indirect block
    /// of a growing file) then needs no second, nested walk of the alloc
    /// map file, which overflowed the kernel stack. The pointers change
    /// only under the barrier (disks added, metadata copies repaired):
    /// dropped when it comes back, updated by the repair.
    pub segs: BTreeMap<(u64, u64), (BlockPtr, u32)>,
    /// Keys of `segs` filled by the operation running now: forgotten if
    /// it fails (they may hold its uncommitted pointers).
    pub segs_added: Vec<(u64, u64)>,
    /// Segment lookups deferred to the top of the stack. Boxed: `Fs` is
    /// built on the kernel stack.
    pub seg_wait: alloc::boxed::Box<SegWait>,
    /// Cluster-wide counts of the allocation manager (§10.7). Boxed: `Fs`
    /// is built on the kernel stack.
    pub mgr: alloc::boxed::Box<MgrState>,
    /// The count of the maps in progress: maps larger than the cache are
    /// counted over several rounds (§10.7).
    counting: Option<alloc::boxed::Box<Partial>>,
    /// A separate, resumable per-disk or per-pool statistics scan.
    stats_counting: Option<(Vec<u32>, alloc::boxed::Box<Partial>)>,
}

/// A report sent and not answered yet.
#[derive(Debug, Default)]
pub struct Inflight {
    segs: BTreeMap<(u32, u32), u32>,
    inos: BTreeMap<u32, u32>,
    seed: bool,
    delta_blocks: i64,
    delta_inodes: i64,
}

/// The manager's last summary.
#[derive(Debug, Default)]
pub struct MgrView {
    /// Free blocks per disk and region (`u64::MAX`: not known).
    pub regions: BTreeMap<u32, Vec<u64>>,
    /// Free blocks of the disks that take blocks, if every count is known.
    pub base_free: Option<u64>,
    /// Used inodes, if every count is known.
    pub used_inodes: Option<u64>,
}

/// This node's side of the allocation manager (§10.7): what it changed
/// since its last report, its reports in flight, the manager's last
/// summary.
#[derive(Debug, Default)]
pub struct MgrState {
    /// Free full blocks of the segments `(disk, seg)` changed since the
    /// last report (`seg` = `region × segs_per_region + k`).
    pub segs: BTreeMap<(u32, u32), u32>,
    /// Used inodes of the inode regions changed since the last report.
    pub inos: BTreeMap<u32, u32>,
    /// Blocks freed minus blocks allocated since the last report.
    pub delta_blocks: i64,
    /// Inodes allocated minus inodes freed since the last report.
    pub delta_inodes: i64,
    pub inflight: BTreeMap<u64, Inflight>,
    next_id: u64,
    /// Counts read from disk, sent if the manager asks for a seed.
    pub seed_segs: Vec<tess_proto::msg::AllocSeg>,
    pub seed_inos: Vec<(u32, u32)>,
    /// The manager asked for a seed.
    pub want_seed: bool,
    /// ... and there is none: count the maps again.
    pub recount: bool,
    pub view: Option<MgrView>,
    /// Used inodes as this node counts them (mount count and its own
    /// changes): `statfs` until the manager knows them.
    pub used_local: i64,
}

impl MgrState {
    /// A committed transaction's changes.
    pub fn applied(&mut self, eff: &super::cache::Effects) {
        for (k, v) in &eff.seg_free {
            self.segs.insert(*k, *v);
        }
        for (k, v) in &eff.ino_used {
            self.inos.insert(*k, *v);
        }
        let freed = eff.freed.len() as i64;
        self.delta_blocks += freed - eff.allocated as i64;
        self.delta_inodes += eff.ino_delta;
        self.used_local += eff.ino_delta;
    }

    /// Take the next report's entries: a seed page if the manager asked
    /// for one and it is counted, else the changes (at most `max` of
    /// each). Returns `(id, segs, inos, seed)`.
    pub fn take(
        &mut self,
        max: usize,
    ) -> (u64, Vec<tess_proto::msg::AllocSeg>, Vec<(u32, u32)>, bool) {
        let id = self.next_id;
        self.next_id += 1;
        let mut f = Inflight::default();
        let (segs, inos) =
            if self.want_seed && !(self.seed_segs.is_empty() && self.seed_inos.is_empty()) {
                f.seed = true;
                let ns = self.seed_segs.len().min(max);
                let ni = self.seed_inos.len().min(max);
                let segs: Vec<_> = self.seed_segs.drain(..ns).collect();
                let inos: Vec<_> = self.seed_inos.drain(..ni).collect();
                for s in &segs {
                    f.segs.insert((s.disk, s.seg), s.free);
                }
                for (r, u) in &inos {
                    f.inos.insert(*r, *u);
                }
                (segs, inos)
            } else {
                while f.segs.len() < max {
                    let Some((k, v)) = self.segs.pop_first() else {
                        break;
                    };
                    f.segs.insert(k, v);
                }
                while f.inos.len() < max {
                    let Some((k, v)) = self.inos.pop_first() else {
                        break;
                    };
                    f.inos.insert(k, v);
                }
                f.delta_blocks = core::mem::take(&mut self.delta_blocks);
                f.delta_inodes = core::mem::take(&mut self.delta_inodes);
                let segs = f
                    .segs
                    .iter()
                    .map(|((disk, seg), free)| tess_proto::msg::AllocSeg {
                        disk: *disk,
                        seg: *seg,
                        free: *free,
                    })
                    .collect();
                let inos = f.inos.iter().map(|(r, u)| (*r, *u)).collect();
                (segs, inos)
            };
        let seed = f.seed;
        self.inflight.insert(id, f);
        (id, segs, inos, seed)
    }

    /// The answer to report `id`: the manager's summary, or `None` (not
    /// delivered: its entries are sent again unless newer ones are).
    /// `taking` are the disks that take new blocks.
    pub fn done(&mut self, id: u64, sum: Option<tess_proto::msg::AllocSummary>, taking: &[u32]) {
        let f = self.inflight.remove(&id);
        let Some(sum) = sum else {
            if let Some(f) = f {
                if f.seed {
                    for ((disk, seg), free) in f.segs {
                        self.seed_segs
                            .push(tess_proto::msg::AllocSeg { disk, seg, free });
                    }
                    self.seed_inos.extend(f.inos);
                } else {
                    for (k, v) in f.segs {
                        self.segs.entry(k).or_insert(v);
                    }
                    for (k, v) in f.inos {
                        self.inos.entry(k).or_insert(v);
                    }
                    self.delta_blocks += f.delta_blocks;
                    self.delta_inodes += f.delta_inodes;
                }
            }
            return;
        };
        let mut v = MgrView::default();
        for d in sum.disks {
            v.regions.insert(d.disk, d.regions);
        }
        if sum.complete {
            let mut base = Some(0u64);
            for d in taking {
                base = match (base, v.regions.get(d)) {
                    (Some(b), Some(r)) if !r.contains(&u64::MAX) => {
                        Some(b.saturating_add(r.iter().sum::<u64>()))
                    }
                    _ => None,
                };
            }
            v.base_free = base;
            v.used_inodes = Some(sum.used_inodes);
        }
        self.view = Some(v);
        self.want_seed = sum.want_seed;
        if !sum.want_seed {
            self.seed_segs = Vec::new();
            self.seed_inos = Vec::new();
            self.recount = false;
        } else if self.seed_segs.is_empty()
            && self.seed_inos.is_empty()
            && !f.is_some_and(|f| f.seed)
        {
            // Asked again after the seed was sent: what it lacks was lost
            // since (a failed node's regions). Count again.
            self.recount = true;
        }
    }

    /// Whether another report should follow at once: a seed the manager
    /// waits for, or more changes than one report carries.
    pub fn due(&self, max: usize) -> bool {
        (self.want_seed
            && (self.recount || !(self.seed_segs.is_empty() && self.seed_inos.is_empty())))
            || self.segs.len() > max
            || self.inos.len() > max
    }

    fn deltas(&self) -> (i64, i64) {
        let b = self.inflight.values().map(|f| f.delta_blocks).sum::<i64>() + self.delta_blocks;
        let i = self.inflight.values().map(|f| f.delta_inodes).sum::<i64>() + self.delta_inodes;
        (b, i)
    }

    /// Free blocks of the file system: the manager's count and this
    /// node's changes it has not counted yet. `None` until it knows all.
    pub fn free_blocks(&self) -> Option<u64> {
        let base = self.view.as_ref()?.base_free?;
        Some((base as i64).saturating_add(self.deltas().0).max(0) as u64)
    }

    /// Used inodes of the file system (the manager's, else this node's
    /// count).
    pub fn used_inodes(&self) -> u64 {
        match self.view.as_ref().and_then(|v| v.used_inodes) {
            Some(u) => (u as i64).saturating_add(self.deltas().1).max(0) as u64,
            None => self.used_local.max(0) as u64,
        }
    }

    /// Whether the manager counts no free block in region `r` of `disk`.
    pub fn known_full(&self, disk: u32, r: u32) -> bool {
        self.view
            .as_ref()
            .and_then(|v| v.regions.get(&disk))
            .and_then(|x| x.get(r as usize))
            == Some(&0)
    }
}

/// Segments an operation needed that [`AllocState::segs`] did not have
/// (it was dropped by a reload, which no longer counts the free space, so
/// no longer refills it): looked up before the operation runs again, at
/// the top of the stack, never nested in another walk (a create's three
/// nested block map walks overflowed the 16 KiB kernel stack and reset
/// the VM, release2-4).
#[derive(Debug, Default)]
pub struct SegWait {
    /// To look up.
    pub want: Vec<(u64, u64)>,
    /// `want` is being looked up (the walks are not nested).
    pub resolving: bool,
    /// Looked up for the operation running now and still missed (its own
    /// transaction moved or created them: a repair, a disk added): it
    /// looks those up itself, nested. Cleared when an operation completes.
    pub tried: BTreeSet<(u64, u64)>,
}

impl AllocState {
    /// Region preference for `node` among `n_nodes` (see
    /// [`region_order`]).
    pub fn new(n_regions: u32, n_ino_regions: u32, node_pos: u32, n_nodes: u32) -> Self {
        Self {
            regions: region_order(n_regions, node_pos, n_nodes),
            ino_regions: region_order(n_ino_regions, node_pos, n_nodes),
            node_pos,
            n_nodes,
            ..Self::default()
        }
    }

    /// Allocation cursors, restored when an operation is retried so a
    /// retry allocates the same blocks.
    pub fn cursor(&self) -> Cursor {
        Cursor {
            next_region: self.next_region,
            next_disk: self.next_disk,
            hint: self.hint.clone(),
            ino_hint: self.ino_hint.clone(),
            ino_unit: self.ino_unit.clone(),
        }
    }

    pub fn restore(&mut self, c: Cursor) {
        self.next_region = c.next_region;
        self.next_disk = c.next_disk;
        self.hint = c.hint;
        self.ino_hint = c.ino_hint;
        self.ino_unit = c.ino_unit;
    }

    /// An operation was applied: the segments and inode regions it changed
    /// count as it left them in a count in progress.
    pub fn applied(&mut self, eff: &super::cache::Effects) {
        for p in self
            .counting
            .iter_mut()
            .chain(self.stats_counting.iter_mut().map(|(_, partial)| partial))
        {
            for (k, v) in &eff.seg_free {
                if p.segs.contains_key(k) {
                    p.segs.insert(*k, *v);
                }
            }
            for (k, v) in &eff.ino_used {
                if p.inos.contains_key(k) {
                    p.inos.insert(*k, *v);
                }
            }
        }
        self.mgr.applied(eff);
    }

    pub fn quarantine(&mut self, freed: &[(u32, u64)]) {
        self.quarantine.extend(freed.iter().copied());
    }

    /// Account blocks allocated by a committed transaction.
    pub fn allocated(&mut self, n: u64) {
        self.free_blocks = self.free_blocks.saturating_sub(n);
    }

    /// Free blocks for the reserve (§10.6): the cluster-wide count when the
    /// allocation manager knows it (§10.7), else this node's.
    pub fn free_estimate(&self) -> u64 {
        self.mgr.free_blocks().unwrap_or(self.free_blocks)
    }

    /// The journal holding the frees is durable: blocks become reusable.
    /// Returns them.
    /// Freed blocks waiting for the next commit.
    pub fn n_quarantined(&self) -> u64 {
        (self.quarantine.len() + self.committing.len()) as u64
    }

    /// The quarantine goes with a commit whose I/O runs on: blocks freed
    /// from now on wait for the next one.
    pub fn quarantine_committing(&mut self) {
        let q = core::mem::take(&mut self.quarantine);
        self.committing.extend(q);
    }

    /// That commit is durable: its freed blocks are reusable. Returns them.
    pub fn release_committing(&mut self) -> BTreeSet<(u32, u64)> {
        self.free_blocks += self.committing.len() as u64;
        core::mem::take(&mut self.committing)
    }

    pub fn release_quarantine(&mut self) -> BTreeSet<(u32, u64)> {
        self.free_blocks += self.quarantine.len() as u64;
        core::mem::take(&mut self.quarantine)
    }
}

impl Ctx<'_> {
    fn sys_gen(&mut self, ino: u64) -> Result<u32, FsError> {
        Ok(self.inode(ino)?.generation)
    }

    /// Look up the segments operations needed ([`AllocState::segs_want`])
    /// into the cache, with nothing else on the stack (§10.1). The
    /// pointers are the committed ones: nothing has run in this
    /// transaction yet, so they are kept whatever becomes of it.
    pub(super) fn resolve_segs(&mut self) -> Result<(), FsError> {
        if self.alloc.seg_wait.want.is_empty() {
            return Ok(());
        }
        self.alloc.seg_wait.resolving = true;
        let r = self.resolve_segs_in();
        self.alloc.seg_wait.resolving = false;
        r
    }

    #[inline(never)]
    fn resolve_segs_in(&mut self) -> Result<(), FsError> {
        while let Some(&(map, logical)) = self.alloc.seg_wait.want.last() {
            if !self.alloc.segs.contains_key(&(map, logical)) {
                let a = self
                    .bmap(map, logical, Create::No)?
                    .ok_or(FsError::Corrupt)?
                    .ptr;
                let g = self.sys_gen(map)?;
                self.alloc.segs.insert((map, logical), (a, g));
            }
            self.alloc.seg_wait.tried.insert((map, logical));
            self.alloc.seg_wait.want.pop();
        }
        Ok(())
    }

    /// Segment `k` of region `r` of disk `d` now has `free` free full
    /// blocks (reported to the allocation manager, §10.7).
    fn seg_changed(&mut self, d: &super::geo::Disk, r: u32, k: u64, free: u32) {
        let spr = self.geo.segs_per_region(d);
        if let Ok(seg) = u32::try_from(u64::from(r) * spr + k) {
            self.tx.x().seg_free.push(((d.index, seg), free));
        }
    }

    /// Address of alloc map segment `k` of `(region, disk)`.
    fn segment(
        &mut self,
        region: u32,
        disk: u32,
        k: u64,
    ) -> Result<(BlockPtr, tess_format::block::Expect), FsError> {
        let (map, logical) = self.geo.seg_logical(region, disk, k)?;
        let (a, g) = match self.alloc.segs.get(&(map, logical)) {
            Some(x) => *x,
            // Inside an operation: looked up before it runs again.
            None if !self.alloc.seg_wait.resolving
                && self.view.is_none()
                && !self.alloc.seg_wait.tried.contains(&(map, logical)) =>
            {
                if !self.alloc.seg_wait.want.contains(&(map, logical)) {
                    self.alloc.seg_wait.want.push((map, logical));
                }
                return Err(FsError::Need);
            }
            None => {
                let a = self
                    .bmap(map, logical, Create::No)?
                    .ok_or(FsError::Corrupt)?
                    .ptr;
                let g = self.sys_gen(map)?;
                if self.view.is_none() {
                    self.alloc.segs.insert((map, logical), (a, g));
                    self.alloc.segs_added.push((map, logical));
                }
                (a, g)
            }
        };
        Ok((a, self.expect(BlockType::Alloc, map, g, logical)))
    }

    /// Allocate one full block for `u`, striping round-robin over the
    /// disks that take it (§10.1). The last [`RESERVE_BLOCKS`] free blocks
    /// are kept for operations that free space (§10.6): a file system
    /// filled by writes can still delete and truncate (a snapshot's
    /// copy-on-write of the indirect blocks they change needs blocks).
    pub fn alloc_for(&mut self, u: Use) -> Result<DiskAddr, FsError> {
        // The blocks this transaction took so far are not in the count yet
        // (it changes when the transaction is applied).
        let free = self.alloc.free_estimate().saturating_sub(self.tx.allocated);
        if !self.alloc.freeing && free <= RESERVE_BLOCKS {
            return Err(FsError::NoSpace);
        }
        let nr = self.alloc.regions.len();
        let down = &self.alloc.down;
        let disks: Vec<u32> = self
            .geo
            .disks
            .iter()
            .filter(|d| d.takes(u) && !down.contains(&d.index))
            .map(|d| d.index)
            .collect();
        let nd = disks.len();
        // First the regions the allocation manager counts free blocks in
        // (§10.7), then, if none had any, the others (its counts lag).
        let mut skipped = false;
        for pass in 0..2 {
            if pass == 1 && !skipped {
                break;
            }
            for i in 0..nr {
                let ri = (self.alloc.next_region + i) % nr;
                let r = *self.alloc.regions.get(ri).ok_or(FsError::Corrupt)?;
                for j in 0..nd {
                    let di = (self.alloc.next_disk + j) % nd;
                    let disk = *disks.get(di).ok_or(FsError::Corrupt)?;
                    let full = self.known_full(r, disk);
                    skipped |= full;
                    if full != (pass == 1) {
                        continue;
                    }
                    if let Some(b) = self.alloc_in(r, disk)? {
                        self.alloc.next_region = ri;
                        self.alloc.next_disk = (di + 1) % nd;
                        return Ok(self.geo.block_addr(disk, b));
                    }
                }
            }
        }
        Err(FsError::NoSpace)
    }

    /// Whether region `r` of `disk` is not worth reading for a free block:
    /// the allocation manager counts none there (§10.7), and this node
    /// does not own the region (whose maps it has cached, exact).
    fn known_full(&self, r: u32, disk: u32) -> bool {
        if !self.alloc.mgr.known_full(disk, r) {
            return false;
        }
        let Ok(d) = self.geo.disk(disk) else {
            return false;
        };
        let key = tess_proto::types::TokenKey::AllocRegion {
            pool: d.pool,
            region: r,
        };
        !self.locks.enabled || self.locks.held.get(&key) != Some(&tess_proto::types::Mode::Xw)
    }

    /// A block for `u` with `n` copies (§12): the first striped as
    /// [`Ctx::alloc_for`], each other on a disk of a failure group none of
    /// the copies before is in (as many as the disks allow: with fewer
    /// failure groups than copies, fewer copies, like GPFS's
    /// `strictReplication=whenpossible`).
    pub fn alloc_ptr(&mut self, u: Use, n: u8) -> Result<BlockPtr, FsError> {
        let first = self.alloc_for(u)?;
        let mut addrs: Vec<DiskAddr> = alloc::vec![first];
        while addrs.len() < usize::from(n).min(tess_format::MAX_REPL) {
            let used: Vec<u32> = addrs
                .iter()
                .filter_map(|a| self.geo.disk(a.disk).ok().map(|d| d.fg))
                .collect();
            // Disks of a new failure group, from the one after the last
            // copy's disk (copies spread like the first ones).
            let last = addrs.last().map_or(0, |a| a.disk);
            let mut cand: Vec<u32> = self
                .geo
                .disks
                .iter()
                .filter(|d| {
                    d.takes(u) && !self.alloc.down.contains(&d.index) && !used.contains(&d.fg)
                })
                .map(|d| d.index)
                .collect();
            let at = cand.iter().position(|d| *d > last).unwrap_or(0);
            cand.rotate_left(at);
            let mut got = None;
            for d in cand {
                match self.alloc_on(u, d) {
                    Ok(a) => {
                        got = Some(a);
                        break;
                    }
                    Err(FsError::NoSpace) => {}
                    Err(e) => return Err(e),
                }
            }
            match got {
                Some(a) => addrs.push(a),
                None => break,
            }
        }
        Ok(super::copies_ptr(self.geo, &addrs))
    }

    /// A metadata block with the file system's metadata copies (§12).
    pub fn alloc_meta_ptr(&mut self) -> Result<BlockPtr, FsError> {
        let n = self.geo.repl_meta;
        self.alloc_ptr(Use::Meta, n)
    }

    /// Copies of a new data block of `d`: its own count (`repl_data`, set
    /// from the file system's default when it was created), at most the
    /// file system's maximum.
    pub fn data_copies(&self, d: &tess_format::inode::DiskInode) -> u8 {
        let n = if d.repl_data == 0 {
            self.geo.repl_data
        } else {
            d.repl_data
        };
        n.clamp(1, self.geo.max_repl_data.max(1))
    }

    /// Allocate one full block for `u` on disk `disk` (restripe).
    pub fn alloc_on(&mut self, u: Use, disk: u32) -> Result<DiskAddr, FsError> {
        self.alloc_on_rec(u, disk, false)
    }

    /// [`Ctx::alloc_on`]; with `rec`, also on a disk being repaired.
    pub fn alloc_on_rec(&mut self, u: Use, disk: u32, rec: bool) -> Result<DiskAddr, FsError> {
        let down =
            self.alloc.down.contains(&disk) && !(rec && self.alloc.recovering.contains(&disk));
        if !self.geo.disk(disk)?.takes(u) || down {
            return Err(FsError::Inval);
        }
        let nr = self.alloc.regions.len();
        let mut skipped = false;
        for pass in 0..2 {
            if pass == 1 && !skipped {
                break;
            }
            for i in 0..nr {
                let ri = (self.alloc.next_region + i) % nr;
                let r = *self.alloc.regions.get(ri).ok_or(FsError::Corrupt)?;
                let full = self.known_full(r, disk);
                skipped |= full;
                if full != (pass == 1) {
                    continue;
                }
                if let Some(b) = self.alloc_in(r, disk)? {
                    return Ok(self.geo.block_addr(disk, b));
                }
            }
        }
        Err(FsError::NoSpace)
    }

    fn alloc_in(&mut self, r: u32, disk: u32) -> Result<Option<u64>, FsError> {
        let d = *self.geo.disk(disk)?;
        let (first, end) = self.geo.region_blocks(&d, r);
        let cap = self.geo.seg_capacity();
        let hint = self.alloc.hint.get(&(r, disk)).copied().unwrap_or(first);
        // Free full blocks of the segments read: if the region has none
        // the node can take, they are reported (§10.7; they count blocks
        // freed and not committed yet).
        let mut seen = Vec::new();
        // Two passes: from the hint to the end, then from the start.
        for (lo, hi) in [(hint.max(first), end), (first, hint.min(end))] {
            let mut k = (lo - first) / cap;
            while first + k * cap < hi {
                let seg_first = first + k * cap;
                let (a, exp) = self.segment(r, disk, k)?;
                let loc = self.unit(&a)?;
                self.lock(self.block_key(&exp), tess_proto::types::Mode::Ro, loc)?;
                self.verify(loc, &exp)?;
                let (quarantine, committing) = (&self.alloc.quarantine, &self.alloc.committing);
                let bs = self.geo.block_size();
                let raw = self.tx.read(self.cache, loc, bs)?;
                let pl = raw
                    .get(tess_format::block::payload_range(bs)?)
                    .ok_or(FsError::Corrupt)?;
                let seg = SegmentRef::new(pl)?;
                seen.push((k, seg.free_full()));
                let n = u64::from(seg.info().n_blocks);
                let start = lo.saturating_sub(seg_first);
                let stop = (hi - seg_first).min(n);
                let found = (start..stop).find(|b| {
                    seg.block_bits(*b as u32)
                        .is_some_and(|bits| bits.iter().all(|x| *x == 0))
                        && !quarantine.contains(&(disk, seg_first + b))
                        && !committing.contains(&(disk, seg_first + b))
                });
                if let Some(b) = found {
                    let s = self.geo.subs_per_block();
                    let ff = self.block_mut(&a, &exp, |pl| {
                        let mut g = Segment::new(pl)?;
                        g.set_range(b as u32, 0, s, true, false)?;
                        Ok(g.as_ref().free_full())
                    })?;
                    self.seg_changed(&d, r, k, ff);
                    self.alloc.hint.insert((r, disk), seg_first + b + 1);
                    self.tx.allocated += 1;
                    return Ok(Some(seg_first + b));
                }
                k += 1;
            }
        }
        let spr = self.geo.segs_per_region(&d);
        for (k, free) in seen {
            if let Ok(seg) = u32::try_from(u64::from(r) * spr + k) {
                self.alloc.mgr.segs.insert((disk, seg), free);
            }
        }
        Ok(None)
    }

    /// Free one full block.
    pub fn free_block(&mut self, a: DiskAddr) -> Result<(), FsError> {
        let d = *self.geo.disk(a.disk)?;
        let block = self.geo.addr_block(a)?;
        let r = self.geo.block_region(&d, block)?;
        let (first, _) = self.geo.region_blocks(&d, r);
        let cap = self.geo.seg_capacity();
        let rel = block - first;
        let (sa, exp) = self.segment(r, a.disk, rel / cap)?;
        let s = self.geo.subs_per_block();
        let ff = self.block_mut(&sa, &exp, |pl| {
            let mut g = Segment::new(pl)?;
            g.set_range((rel % cap) as u32, 0, s, false, false)?;
            Ok(g.as_ref().free_full())
        })?;
        self.seg_changed(&d, r, rel / cap, ff);
        self.tx.freed.push((a.disk, block));
        Ok(())
    }

    fn ino_map(&mut self, r: u32) -> Result<(BlockPtr, tess_format::block::Expect), FsError> {
        let a = self
            .bmap(sysino::INO_ALLOC, u64::from(r), Create::No)?
            .ok_or(FsError::Corrupt)?
            .ptr;
        let g = self.sys_gen(sysino::INO_ALLOC)?;
        Ok((
            a,
            self.expect(BlockType::InoAlloc, sysino::INO_ALLOC, g, u64::from(r)),
        ))
    }

    /// The inodes `alloc_ino(for_slot)` would hand out next (`n` at
    /// most), from the cached inode maps only: the record unit keys of a
    /// create's likely future, for token prefetch. Empty when nothing is
    /// cached.
    pub fn next_inodes(&mut self, n: usize, for_slot: Option<u16>) -> Vec<u64> {
        let mut out = Vec::new();
        let per_unit = self.ino_per_unit();
        let pos = for_slot.map_or(self.alloc.node_pos, u32::from);
        let regions = if pos == self.alloc.node_pos {
            self.alloc.ino_regions.clone()
        } else {
            region_order(self.geo.n_ino_regions, pos, self.alloc.n_nodes)
        };
        for r in regions {
            let Ok((a, exp)) = self.ino_map(r) else { break };
            // Only what is cached: this is a guess, it must not read.
            let Ok(loc) = self.loc(a.addr[0]) else { break };
            if !self.cache.contains(loc) {
                break;
            }
            let (_, hint) = self.ino_cursor(r);
            let rest = self.alloc.ino_unit.get(&pos).copied();
            let Ok(pl) = self.block(&a, &exp) else { break };
            let Ok(map) = InoMapRef::open(pl) else { break };
            if let Some(ino) = rest
                && !ino.is_multiple_of(per_unit)
                && map.state(ino) == Some(InoState::Free)
            {
                out.push(ino);
            }
            let mut from = hint;
            while out.len() < n {
                match free_unit(&map, from, per_unit) {
                    Some(u) => {
                        out.extend((u..u + per_unit).take(n - out.len()));
                        from = u + per_unit;
                    }
                    None => break,
                }
            }
            if !out.is_empty() {
                break;
            }
        }
        out
    }

    /// Inode records per record unit (the unit of `InodeRec` tokens).
    fn ino_per_unit(&self) -> u64 {
        (self.geo.sub_size() / self.geo.inode_size as u64).max(1)
    }

    /// First user inode of region `r` and where its search starts.
    fn ino_cursor(&self, r: u32) -> (u64, u64) {
        let per_unit = self.ino_per_unit();
        // User inodes never share a record unit with system inodes:
        // every node reads those, so a shared unit would bounce between
        // nodes on every change of the user inode.
        let first_user = sysino::FIRST_USER.div_ceil(per_unit) * per_unit;
        let base = (u64::from(r) * u64::from(INOS_PER_REGION)).max(first_user);
        // Start after the last unit taken here (the map is filled in
        // order); wrap around for inodes freed meanwhile.
        let hint = self
            .alloc
            .ino_hint
            .get(&r)
            .copied()
            .unwrap_or(base)
            .max(base);
        (base, hint)
    }

    /// Allocate an inode number for the node in log slot `for_slot`
    /// (`None`: this node; else the node a directory metanode creates it
    /// for, §9.8), from that node's inode regions first, as it would
    /// itself: unlinking and freeing its files then change its own
    /// regions' maps, not the metanode's. It goes in the record unit last
    /// given to that node while that has room, else in a unit no inode is
    /// used in; only a map without such a unit gives any free inode.
    pub fn alloc_ino(&mut self, for_slot: Option<u16>) -> Result<u64, FsError> {
        let per_unit = self.ino_per_unit();
        let pos = for_slot.map_or(self.alloc.node_pos, u32::from);
        let regions = if pos == self.alloc.node_pos {
            self.alloc.ino_regions.clone()
        } else {
            region_order(self.geo.n_ino_regions, pos, self.alloc.n_nodes)
        };
        let rest = self
            .alloc
            .ino_unit
            .get(&pos)
            .copied()
            .filter(|i| !i.is_multiple_of(per_unit));
        for whole in [true, false] {
            for &r in &regions {
                let (a, exp) = self.ino_map(r)?;
                let (base, hint) = self.ino_cursor(r);
                let map = InoMapRef::open(self.block(&a, &exp)?)?;
                // A full region is skipped without scanning it.
                if map.n_used() >= map.n_inodes() {
                    continue;
                }
                let found = if whole {
                    rest.filter(|i| map.state(*i) == Some(InoState::Free))
                        .or_else(|| {
                            free_unit(&map, hint, per_unit)
                                .or_else(|| free_unit(&map, base, per_unit).filter(|i| *i < hint))
                        })
                } else {
                    map.find_free(hint)
                        .or_else(|| map.find_free(base).filter(|i| *i < hint))
                };
                let Some(ino) = found else { continue };
                let used = self.block_mut(&a, &exp, |pl| {
                    let mut m = InoMap::new(pl)?;
                    m.set(ino, InoState::Used)?;
                    Ok(m.as_ref().n_used())
                })?;
                let x = self.tx.x();
                x.ino_used.push((r, used));
                x.ino_delta += 1;
                let next_unit = (ino / per_unit + 1) * per_unit;
                if next_unit > hint {
                    self.alloc.ino_hint.insert(r, next_unit);
                }
                self.alloc.ino_unit.insert(pos, ino + 1);
                return Ok(ino);
            }
        }
        Err(FsError::NoSpace)
    }

    pub fn free_ino(&mut self, ino: u64) -> Result<(), FsError> {
        let r = self.geo.ino_region(ino)?;
        let (a, exp) = self.ino_map(r)?;
        let used = self.block_mut(&a, &exp, |pl| {
            let mut m = InoMap::new(pl)?;
            m.set(ino, InoState::Free)?;
            Ok(m.as_ref().n_used())
        })?;
        let x = self.tx.x();
        x.ino_used.push((r, used));
        x.ino_delta -= 1;
        Ok(())
    }

    /// Count free blocks of the specified disks in bounded, resumable rounds.
    /// Statistics are approximate when other nodes change the maps concurrently.
    pub fn count_free_disks(&mut self, disks: &[u32]) -> Result<u64, FsError> {
        let mut p = match self.alloc.stats_counting.take() {
            Some((keys, p)) if keys == disks => p,
            _ => Default::default(),
        };
        let budget = self.cache.cap() / 2;
        let mut free = 0;
        let mut need = false;
        let cap = self.geo.seg_capacity();
        for &disk in disks {
            let d = *self.geo.disk(disk)?;
            let spr = self.geo.segs_per_region(&d);
            for r in 0..self.geo.n_regions {
                let (first, end) = self.geo.region_blocks(&d, r);
                let mut k = 0;
                while first + k * cap < end {
                    let seg =
                        u32::try_from(u64::from(r) * spr + k).map_err(|_| FsError::Corrupt)?;
                    let n = match p.segs.get(&(disk, seg)).copied() {
                        Some(n) => Ok(n),
                        None if self.cache.wanted_bytes() >= budget => Err(FsError::Need),
                        None => self.segment(r, disk, k).and_then(|(a, exp)| {
                            let pl = self.block(&a, &exp)?;
                            Ok(SegmentRef::new(pl)?.count_free().0)
                        }),
                    };
                    match n {
                        Ok(n) => {
                            p.segs.insert((disk, seg), n);
                            free += u64::from(n);
                        }
                        Err(FsError::Need) => need = true,
                        Err(e) => return Err(e),
                    }
                    k += 1;
                }
            }
        }
        if need {
            self.alloc.stats_counting = Some((disks.to_vec(), p));
            return Err(FsError::Need);
        }
        Ok(free)
    }

    /// Count free blocks in every segment (mount-time statistics) of the
    /// disks that take new blocks (`Ready`), and used inodes in every
    /// inode region. Returns the free blocks and the counts per segment
    /// and inode region, a seed for the allocation manager (§10.7; slots
    /// past a region's last segment count 0). Maps larger than the cache
    /// take several rounds (`Need`): each keeps what it counted (updated
    /// by the operations applied meanwhile, [`AllocState::applied`]) and
    /// asks for at most half of the cache, so blocks read never evict
    /// those still to count.
    pub fn count_free(&mut self) -> Result<Counted, FsError> {
        let mut p = self.alloc.counting.take().unwrap_or_default();
        let budget = self.cache.cap() / 2;
        let mut c = Counted::default();
        let disks: Vec<_> = self
            .geo
            .disks
            .iter()
            .filter(|d| d.status == tess_format::desc::DiskStatus::Ready)
            .copied()
            .collect();
        let mut need = false;
        let cap = self.geo.seg_capacity();
        for r in 0..self.geo.n_regions {
            for d in &disks {
                let (first, end) = self.geo.region_blocks(d, r);
                let spr = self.geo.segs_per_region(d);
                for k in 0..spr {
                    let seg =
                        u32::try_from(u64::from(r) * spr + k).map_err(|_| FsError::Corrupt)?;
                    if first + k * cap >= end {
                        c.segs.push(tess_proto::msg::AllocSeg {
                            disk: d.index,
                            seg,
                            free: 0,
                        });
                        continue;
                    }
                    let counted = p.segs.get(&(d.index, seg)).copied();
                    // Queue segment reads (up to the budget) before failing.
                    let n = match counted {
                        Some(n) => Ok(n),
                        None if self.cache.wanted_bytes() >= budget => Err(FsError::Need),
                        None => self.segment(r, d.index, k).and_then(|(a, exp)| {
                            let pl = self.block(&a, &exp)?;
                            Ok(SegmentRef::new(pl)?.count_free().0)
                        }),
                    };
                    match n {
                        Ok(n) => {
                            p.segs.insert((d.index, seg), n);
                            c.free += u64::from(n);
                            c.segs.push(tess_proto::msg::AllocSeg {
                                disk: d.index,
                                seg,
                                free: n,
                            });
                        }
                        Err(FsError::Need) => need = true,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        for r in 0..self.geo.n_ino_regions {
            let n = match p.inos.get(&r).copied() {
                Some(n) => Ok(n),
                None if self.cache.wanted_bytes() >= budget => Err(FsError::Need),
                None => self.ino_map(r).and_then(|(a, exp)| {
                    let pl = self.block(&a, &exp)?;
                    Ok(InoMapRef::open(pl)?.n_used())
                }),
            };
            match n {
                Ok(n) => {
                    p.inos.insert(r, n);
                    c.inos.push((r, n));
                }
                Err(FsError::Need) => need = true,
                Err(e) => return Err(e),
            }
        }
        if need {
            self.alloc.counting = Some(p);
            return Err(FsError::Need);
        }
        Ok(c)
    }

    /// Physical blocks of `(region, disk)` marked used in the alloc map
    /// (fsck).
    pub(crate) fn used_blocks(&mut self, r: u32, disk: u32) -> Result<Vec<u64>, FsError> {
        let d = *self.geo.disk(disk)?;
        let (first, end) = self.geo.region_blocks(&d, r);
        let cap = self.geo.seg_capacity();
        let mut out = Vec::new();
        let mut k = 0;
        while first + k * cap < end {
            let seg_first = first + k * cap;
            let (a, exp) = self.segment(r, disk, k)?;
            let seg = SegmentRef::new(self.block(&a, &exp)?)?;
            for b in 0..seg.info().n_blocks {
                if seg
                    .block_bits(b)
                    .is_some_and(|bits| bits.iter().any(|x| *x != 0))
                {
                    out.push(seg_first + u64::from(b));
                }
            }
            k += 1;
        }
        Ok(out)
    }

    /// Mark one full block used (fsck repair of a referenced free block).
    pub(crate) fn mark_used(&mut self, a: DiskAddr) -> Result<(), FsError> {
        let d = *self.geo.disk(a.disk)?;
        let block = self.geo.addr_block(a)?;
        let r = self.geo.block_region(&d, block)?;
        let (first, _) = self.geo.region_blocks(&d, r);
        let cap = self.geo.seg_capacity();
        let rel = block - first;
        let (sa, exp) = self.segment(r, a.disk, rel / cap)?;
        let s = self.geo.subs_per_block();
        let ff = self.block_mut(&sa, &exp, |pl| {
            let mut g = Segment::new(pl)?;
            g.set_range((rel % cap) as u32, 0, s, true, false)?;
            Ok(g.as_ref().free_full())
        })?;
        self.seg_changed(&d, r, rel / cap, ff);
        Ok(())
    }

    /// Inodes of inode region `r` and their states (fsck).
    pub(crate) fn ino_states(&mut self, r: u32) -> Result<Vec<(u64, InoState)>, FsError> {
        let (a, exp) = self.ino_map(r)?;
        let m = InoMapRef::new(self.block(&a, &exp)?)?;
        let first = m.first_ino();
        let mut out = Vec::new();
        for i in 0..u64::from(m.n_inodes()) {
            if let Some(st) = m.state(first + i)
                && st != InoState::Free
            {
                out.push((first + i, st));
            }
        }
        Ok(out)
    }

    /// Mark `ino` an orphan (no links, still allocated) or not: the
    /// `ORPHAN` inode flag and the flag in its inode map, in the
    /// caller's transaction (§10.3, I.10). Orphans are freed by the last
    /// node using them, or found again by [`super::ops::Fs::orphans`] after
    /// a crash.
    pub(crate) fn set_orphan(&mut self, ino: u64, on: bool) -> Result<(), FsError> {
        let mut d = self.inode(ino)?;
        if on {
            d.flags |= tess_format::inode::iflags::ORPHAN;
        } else {
            d.flags &= !tess_format::inode::iflags::ORPHAN;
        }
        self.put_inode(ino, &d)?;
        self.sync_ino_flag(ino)
    }

    /// Set `ino` `UsedFlagged` in its inode map while it is an orphan or
    /// has a shift recorded (§10.5), else `Used`: either is found again
    /// after a crash, and one ending must not clear the other's flag.
    pub(crate) fn sync_ino_flag(&mut self, ino: u64) -> Result<(), FsError> {
        let d = self.inode(ino)?;
        let want = if d.flags & tess_format::inode::iflags::ORPHAN != 0
            || d.shift.op != tess_format::inode::shift_op::NONE
        {
            InoState::UsedFlagged
        } else {
            InoState::Used
        };
        let r = self.geo.ino_region(ino)?;
        let (a, exp) = self.ino_map(r)?;
        // Header checked only (InoMapRef::open): a full check counts
        // every state of the region, too much for every unlink.
        if InoMapRef::open(self.block(&a, &exp)?)?.state(ino) == Some(want) {
            return Ok(());
        }
        self.set_ino_state(ino, want)
    }

    /// Set the state of `ino` in its inode map (fsck repair).
    pub(crate) fn set_ino_state(&mut self, ino: u64, st: InoState) -> Result<(), FsError> {
        let r = self.geo.ino_region(ino)?;
        let (a, exp) = self.ino_map(r)?;
        self.block_mut(&a, &exp, |pl| Ok(InoMap::new(pl)?.set(ino, st)?))
    }
}

/// Region preference of the node at position `node_pos` among `n_nodes`:
/// regions `r` with `r % n_nodes == node_pos` first, then the others.
pub fn region_order(n: u32, node_pos: u32, n_nodes: u32) -> Vec<u32> {
    let n_nodes = n_nodes.max(1);
    let (mut own, mut other): (Vec<u32>, Vec<u32>) =
        (0..n).partition(|r| r % n_nodes == node_pos % n_nodes);
    own.append(&mut other);
    own
}

/// First inode at or after `from` starting a record unit (`per_unit`
/// inodes, aligned) whose inodes are all free.
fn free_unit(map: &InoMapRef<'_>, from: u64, per_unit: u64) -> Option<u64> {
    let mut from = from;
    loop {
        let i = map.find_free(from)?;
        let u = i / per_unit * per_unit;
        if u == i && (u..u + per_unit).all(|j| map.state(j) == Some(InoState::Free)) {
            return Some(u);
        }
        from = u + per_unit;
    }
}

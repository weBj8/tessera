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

/// Saved allocation cursors.
pub struct Cursor {
    next_region: usize,
    next_disk: usize,
    hint: BTreeMap<(u32, u32), u64>,
    ino_hint: BTreeMap<u32, u64>,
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
    /// `(disk, block)` freed since the last durable journal commit.
    quarantine: BTreeSet<(u32, u64)>,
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
    /// Region preference for `node` among `n_nodes`: regions `r` with
    /// `r % n_nodes == node_pos` first, then the others.
    pub fn new(n_regions: u32, n_ino_regions: u32, node_pos: u32, n_nodes: u32) -> Self {
        let order = |n: u32| {
            let n_nodes = n_nodes.max(1);
            let (mut own, mut other): (Vec<u32>, Vec<u32>) =
                (0..n).partition(|r| r % n_nodes == node_pos % n_nodes);
            own.append(&mut other);
            own
        };
        Self {
            regions: order(n_regions),
            ino_regions: order(n_ino_regions),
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
        }
    }

    pub fn restore(&mut self, c: Cursor) {
        self.next_region = c.next_region;
        self.next_disk = c.next_disk;
        self.hint = c.hint;
        self.ino_hint = c.ino_hint;
    }

    pub fn quarantine(&mut self, freed: &[(u32, u64)]) {
        self.quarantine.extend(freed.iter().copied());
    }

    /// Account blocks allocated by a committed transaction.
    pub fn allocated(&mut self, n: u64) {
        self.free_blocks = self.free_blocks.saturating_sub(n);
    }

    /// The journal holding the frees is durable: blocks become reusable.
    /// Returns them.
    /// Freed blocks waiting for the next commit.
    pub fn n_quarantined(&self) -> u64 {
        self.quarantine.len() as u64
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
        if !self.alloc.freeing && self.alloc.free_blocks <= RESERVE_BLOCKS {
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
        for i in 0..nr {
            let ri = (self.alloc.next_region + i) % nr;
            let r = *self.alloc.regions.get(ri).ok_or(FsError::Corrupt)?;
            for j in 0..nd {
                let di = (self.alloc.next_disk + j) % nd;
                let disk = *disks.get(di).ok_or(FsError::Corrupt)?;
                if let Some(b) = self.alloc_in(r, disk)? {
                    self.alloc.next_region = ri;
                    self.alloc.next_disk = (di + 1) % nd;
                    return Ok(self.geo.block_addr(disk, b));
                }
            }
        }
        Err(FsError::NoSpace)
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
        for i in 0..nr {
            let ri = (self.alloc.next_region + i) % nr;
            let r = *self.alloc.regions.get(ri).ok_or(FsError::Corrupt)?;
            if let Some(b) = self.alloc_in(r, disk)? {
                return Ok(self.geo.block_addr(disk, b));
            }
        }
        Err(FsError::NoSpace)
    }

    fn alloc_in(&mut self, r: u32, disk: u32) -> Result<Option<u64>, FsError> {
        let d = *self.geo.disk(disk)?;
        let (first, end) = self.geo.region_blocks(&d, r);
        let cap = self.geo.seg_capacity();
        let hint = self.alloc.hint.get(&(r, disk)).copied().unwrap_or(first);
        // Two passes: from the hint to the end, then from the start.
        for (lo, hi) in [(hint.max(first), end), (first, hint.min(end))] {
            let mut k = (lo - first) / cap;
            while first + k * cap < hi {
                let seg_first = first + k * cap;
                let (a, exp) = self.segment(r, disk, k)?;
                let loc = self.unit(&a)?;
                self.lock(self.block_key(&exp), tess_proto::types::Mode::Ro, loc)?;
                self.verify(loc, &exp)?;
                let quarantine = &self.alloc.quarantine;
                let bs = self.geo.block_size();
                let raw = self.tx.read(self.cache, loc, bs)?;
                let pl = raw
                    .get(tess_format::block::payload_range(bs)?)
                    .ok_or(FsError::Corrupt)?;
                let seg = SegmentRef::new(pl)?;
                let n = u64::from(seg.info().n_blocks);
                let start = lo.saturating_sub(seg_first);
                let stop = (hi - seg_first).min(n);
                let found = (start..stop).find(|b| {
                    seg.block_bits(*b as u32)
                        .is_some_and(|bits| bits.iter().all(|x| *x == 0))
                        && !quarantine.contains(&(disk, seg_first + b))
                });
                if let Some(b) = found {
                    let s = self.geo.subs_per_block();
                    self.block_mut(&a, &exp, |pl| {
                        Segment::new(pl)?.set_range(b as u32, 0, s, true, false)?;
                        Ok(())
                    })?;
                    self.alloc.hint.insert((r, disk), seg_first + b + 1);
                    self.tx.allocated += 1;
                    return Ok(Some(seg_first + b));
                }
                k += 1;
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
        self.block_mut(&sa, &exp, |pl| {
            Segment::new(pl)?.set_range((rel % cap) as u32, 0, s, false, false)?;
            Ok(())
        })?;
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

    /// The inodes `alloc_ino` would hand out next (`n` at most), from the
    /// cached inode maps only: the record unit keys of a create's likely
    /// future, for token prefetch. Empty when nothing is cached.
    pub fn next_inodes(&mut self, n: usize) -> Vec<u64> {
        let mut out = Vec::new();
        let per_unit = (self.geo.sub_size() / self.geo.inode_size as u64).max(1);
        let first_user = sysino::FIRST_USER.div_ceil(per_unit) * per_unit;
        for i in 0..self.alloc.ino_regions.len() {
            let Some(&r) = self.alloc.ino_regions.get(i) else {
                break;
            };
            let Ok((a, exp)) = self.ino_map(r) else { break };
            let base = (u64::from(r) * u64::from(INOS_PER_REGION)).max(first_user);
            let hint = self
                .alloc
                .ino_hint
                .get(&r)
                .copied()
                .unwrap_or(base)
                .max(base);
            // Only what is cached: this is a guess, it must not read.
            let Ok(loc) = self.loc(a.addr[0]) else { break };
            if !self.cache.contains(loc) {
                break;
            }
            let Ok(pl) = self.block(&a, &exp) else { break };
            let Ok(map) = InoMapRef::open(pl) else { break };
            let mut from = hint;
            while out.len() < n {
                match map.find_free(from) {
                    Some(ino) => {
                        out.push(ino);
                        from = ino + 1;
                    }
                    None => break,
                }
            }
            if out.len() >= n || !out.is_empty() {
                break;
            }
        }
        out
    }

    /// Allocate an inode number.
    pub fn alloc_ino(&mut self) -> Result<u64, FsError> {
        for i in 0..self.alloc.ino_regions.len() {
            let r = *self.alloc.ino_regions.get(i).ok_or(FsError::Corrupt)?;
            let (a, exp) = self.ino_map(r)?;
            // User inodes never share a record unit with system inodes:
            // every node reads those, so a shared unit would bounce
            // between nodes on every change of the user inode.
            let per_unit = (self.geo.sub_size() / self.geo.inode_size as u64).max(1);
            let first_user = sysino::FIRST_USER.div_ceil(per_unit) * per_unit;
            let base = (u64::from(r) * u64::from(INOS_PER_REGION)).max(first_user);
            // Start after the last inode this node took here (the map is
            // filled in order); wrap around for inodes freed meanwhile.
            let hint = self
                .alloc
                .ino_hint
                .get(&r)
                .copied()
                .unwrap_or(base)
                .max(base);
            let map = InoMapRef::open(self.block(&a, &exp)?)?;
            // A full region is skipped without scanning it.
            if map.n_used() >= map.n_inodes() {
                continue;
            }
            let found = map
                .find_free(hint)
                .or_else(|| map.find_free(base).filter(|i| *i < hint));
            if let Some(ino) = found {
                self.block_mut(
                    &a,
                    &exp,
                    |pl| Ok(InoMap::new(pl)?.set(ino, InoState::Used)?),
                )?;
                self.alloc.ino_hint.insert(r, ino + 1);
                return Ok(ino);
            }
        }
        Err(FsError::NoSpace)
    }

    pub fn free_ino(&mut self, ino: u64) -> Result<(), FsError> {
        let r = self.geo.ino_region(ino)?;
        let (a, exp) = self.ino_map(r)?;
        self.block_mut(
            &a,
            &exp,
            |pl| Ok(InoMap::new(pl)?.set(ino, InoState::Free)?),
        )
    }

    /// Count free blocks of one disk.
    pub fn count_free_disk(&mut self, disk: u32) -> Result<u64, FsError> {
        let d = *self.geo.disk(disk)?;
        let mut free = 0;
        let mut need = false;
        let cap = self.geo.seg_capacity();
        for r in 0..self.geo.n_regions {
            let (first, end) = self.geo.region_blocks(&d, r);
            let mut k = 0;
            while first + k * cap < end {
                match self.segment(r, d.index, k).and_then(|(a, exp)| {
                    let pl = self.block(&a, &exp)?;
                    Ok(u64::from(SegmentRef::new(pl)?.count_free().0))
                }) {
                    Ok(n) => free += n,
                    Err(FsError::Need) => need = true,
                    Err(e) => return Err(e),
                }
                k += 1;
            }
        }
        if need {
            return Err(FsError::Need);
        }
        Ok(free)
    }

    /// Count free blocks in every segment (mount-time statistics).
    /// Free blocks of the disks that take new blocks (`Ready`).
    pub fn count_free(&mut self) -> Result<u64, FsError> {
        let mut free = 0;
        let disks: Vec<_> = self
            .geo
            .disks
            .iter()
            .filter(|d| d.status == tess_format::desc::DiskStatus::Ready)
            .copied()
            .collect();
        let mut need = false;
        for r in 0..self.geo.n_regions {
            for d in &disks {
                let (first, end) = self.geo.region_blocks(d, r);
                let cap = self.geo.seg_capacity();
                let mut k = 0;
                while first + k * cap < end {
                    // Queue all segment reads before failing.
                    match self.segment(r, d.index, k).and_then(|(a, exp)| {
                        let pl = self.block(&a, &exp)?;
                        Ok(u64::from(SegmentRef::new(pl)?.count_free().0))
                    }) {
                        Ok(n) => free += n,
                        Err(FsError::Need) => need = true,
                        Err(e) => return Err(e),
                    }
                    k += 1;
                }
            }
        }
        if need {
            return Err(FsError::Need);
        }
        Ok(free)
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
        self.block_mut(&sa, &exp, |pl| {
            Segment::new(pl)?.set_range((rel % cap) as u32, 0, s, true, false)?;
            Ok(())
        })?;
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
    /// `ORPHAN` inode flag and `UsedFlagged` in its inode map, in the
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
        self.set_ino_state(
            ino,
            if on {
                InoState::UsedFlagged
            } else {
                InoState::Used
            },
        )
    }

    /// Set the state of `ino` in its inode map (fsck repair).
    pub(crate) fn set_ino_state(&mut self, ino: u64, st: InoState) -> Result<(), FsError> {
        let r = self.geo.ino_region(ino)?;
        let (a, exp) = self.ino_map(r)?;
        self.block_mut(&a, &exp, |pl| Ok(InoMap::new(pl)?.set(ino, st)?))
    }
}

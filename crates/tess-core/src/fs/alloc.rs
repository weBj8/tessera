//! Block and inode allocation (§7.7, §9.1, Appendix I.8).
//!
//! Blocks are allocated as whole blocks from the regions this node uses,
//! striping across disks round-robin. Freed blocks are quarantined until
//! the journal holding the free is durable, so they are never reused
//! before the free could be replayed (§7.7).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use tess_format::addr::DiskAddr;
use tess_format::block::BlockType;
use tess_format::inomap::{INOS_PER_REGION, InoMap, InoMapRef, InoState};
use tess_format::region::{Segment, SegmentRef};

use super::bmap::Create;
use super::cache::Loc;
use super::geo::{Use, sysino};
use super::{Ctx, FsError};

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

    /// Address of alloc map segment `k` of `(region, disk)`.
    fn segment(
        &mut self,
        region: u32,
        disk: u32,
        k: u64,
    ) -> Result<(DiskAddr, tess_format::block::Expect), FsError> {
        let (map, logical) = self.geo.seg_logical(region, disk, k)?;
        let a = self
            .bmap(map, logical, Create::No)?
            .ok_or(FsError::Corrupt)?
            .addr;
        let g = self.sys_gen(map)?;
        Ok((a, self.expect(BlockType::Alloc, map, g, logical)))
    }

    /// Allocate one full block for metadata (`system` pool).
    pub fn alloc_block(&mut self) -> Result<DiskAddr, FsError> {
        self.alloc_for(Use::Meta)
    }

    /// Allocate one full block for `u`, striping round-robin over the
    /// disks that take it (§9.1).
    pub fn alloc_for(&mut self, u: Use) -> Result<DiskAddr, FsError> {
        let nr = self.alloc.regions.len();
        let disks: Vec<u32> = self
            .geo
            .disks
            .iter()
            .filter(|d| d.takes(u))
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

    /// Allocate one full block for `u` on disk `disk` (restripe).
    pub fn alloc_on(&mut self, u: Use, disk: u32) -> Result<DiskAddr, FsError> {
        if !self.geo.disk(disk)?.takes(u) {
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
                let loc = Loc::new(a.disk, self.geo.byte_off(a)?);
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
                    self.block_mut(a, &exp, |pl| {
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
        self.block_mut(sa, &exp, |pl| {
            Segment::new(pl)?.set_range((rel % cap) as u32, 0, s, false, false)?;
            Ok(())
        })?;
        self.tx.freed.push((a.disk, block));
        Ok(())
    }

    fn ino_map(&mut self, r: u32) -> Result<(DiskAddr, tess_format::block::Expect), FsError> {
        let a = self
            .bmap(sysino::INO_ALLOC, u64::from(r), Create::No)?
            .ok_or(FsError::Corrupt)?
            .addr;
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
            let Ok(loc) = self.loc(a) else { break };
            if !self.cache.contains(loc) {
                break;
            }
            let Ok(pl) = self.block(a, &exp) else { break };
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
            let map = InoMapRef::open(self.block(a, &exp)?)?;
            // A full region is skipped without scanning it.
            if map.n_used() >= map.n_inodes() {
                continue;
            }
            let found = map
                .find_free(hint)
                .or_else(|| map.find_free(base).filter(|i| *i < hint));
            if let Some(ino) = found {
                self.block_mut(a, &exp, |pl| Ok(InoMap::new(pl)?.set(ino, InoState::Used)?))?;
                self.alloc.ino_hint.insert(r, ino + 1);
                return Ok(ino);
            }
        }
        Err(FsError::NoSpace)
    }

    pub fn free_ino(&mut self, ino: u64) -> Result<(), FsError> {
        let r = self.geo.ino_region(ino)?;
        let (a, exp) = self.ino_map(r)?;
        self.block_mut(a, &exp, |pl| Ok(InoMap::new(pl)?.set(ino, InoState::Free)?))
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
                    let pl = self.block(a, &exp)?;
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
                        let pl = self.block(a, &exp)?;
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
            let seg = SegmentRef::new(self.block(a, &exp)?)?;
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
        self.block_mut(sa, &exp, |pl| {
            Segment::new(pl)?.set_range((rel % cap) as u32, 0, s, true, false)?;
            Ok(())
        })?;
        Ok(())
    }

    /// Inodes of inode region `r` and their states (fsck).
    pub(crate) fn ino_states(&mut self, r: u32) -> Result<Vec<(u64, InoState)>, FsError> {
        let (a, exp) = self.ino_map(r)?;
        let m = InoMapRef::new(self.block(a, &exp)?)?;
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
    /// caller's transaction (§9.3, I.10). Orphans are freed by the last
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
        self.block_mut(a, &exp, |pl| Ok(InoMap::new(pl)?.set(ino, st)?))
    }
}

//! File system geometry: block and subblock sizes, disks, regions and the
//! placement of system files (§7.4, §7.6, §7.7).

use alloc::vec::Vec;

use tess_format::addr::{BlockPtr, DiskAddr};
use tess_format::inomap::INOS_PER_REGION;

use super::FsError;

/// System inode numbers (§7.4).
pub mod sysino {
    pub const INODE_FILE: u64 = 1;
    pub const ROOT: u64 = 2;
    pub const DISKTAB: u64 = 3;
    pub const POOLTAB: u64 = 4;
    pub const JNLTAB: u64 = 6;
    /// Fileset table (§16.2, I.4).
    pub const FSETTAB: u64 = 7;
    /// User and group quota files (§16.3).
    pub const QUOTA_USER: u64 = 8;
    pub const QUOTA_GROUP: u64 = 9;
    /// Fileset quota file (usage and limits per fileset id).
    pub const QUOTA_FILESET: u64 = 10;
    /// Snapshot table (§16.1, I.5).
    pub const SNAPTAB: u64 = 11;
    /// Shadow inode file of the snapshot in slot `s` is `SNAP_BASE + s`.
    pub const SNAP_BASE: u64 = 16;
    pub const INO_ALLOC: u64 = 13;
    /// Journal of log slot `s` is inode `JOURNAL_BASE + s`.
    pub const JOURNAL_BASE: u64 = 32;
    /// Alloc map file of pool `p` is inode `ALLOC_MAP + p` (§10.1).
    pub const ALLOC_MAP: u64 = 64;
    /// First inode number handed out to users.
    pub const FIRST_USER: u64 = ALLOC_MAP + super::MAX_POOLS as u64;
}

/// Blocks after the log in each journal file: the slot's missed-update
/// list (§12.4).
pub const MISSED_BLOCKS: u64 = 4;

/// Maximum log slots: journals live in the reserved inode range 32..64.
pub const MAX_LOG_SLOTS: u32 = (sysino::ALLOC_MAP - sysino::JOURNAL_BASE) as u32;

/// Storage pools per file system (§10.1): pool 0 is `system` (all
/// metadata), the others hold file data only.
pub const MAX_POOLS: u16 = 16;

/// Snapshots per file system (shadow inode files 16..32).
pub const MAX_SNAPS: u16 = 256;
/// Shadow inode files (inodes `SNAP_BASE..`): snapshot slot `s` lives in
/// file `s % SHADOW_FILES` (§16.1).
pub const SHADOW_FILES: u16 = 16;
/// Snapshot ids stay below this: kernel inode numbers of snapshot files
/// are `id << 40 | ino` (§16.1).
pub const MAX_SNAP_ID: u64 = 1 << 22;
/// Before feature level 7 (§18.4): 16 slots, ids below 2^15.
pub const LEGACY_SNAPS: u16 = 16;
pub const LEGACY_SNAP_ID: u64 = 1 << 15;
/// User inode numbers stay below this: a shadow file's records of slot
/// `s` take `2^32` blocks (§16.1), and inodes above it would be taken for
/// snapshot files.
pub const MAX_INODES: u64 = 1 << 36;

/// A snapshot as the core uses it (§16.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snap {
    pub id: u64,
    pub slot: u16,
    /// 0: the whole file system; else the independent fileset whose inode
    /// space it covers (§16.1).
    pub space: u32,
    /// `snap_state` (valid or being deleted).
    pub state: u8,
    pub created_ns: u64,
    pub name: Vec<u8>,
}

/// What a block is allocated for (§10.1, §17).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// Metadata: disks of the `system` pool that take metadata.
    Meta,
    /// File data of a pool: its disks that take data.
    Data(u16),
}

/// One disk of the file system as seen by this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disk {
    /// Index in the disk table, 1-based.
    pub index: u32,
    /// Absolute byte offset of the data area on the NSD (`label.data_start`).
    pub data_start: u64,
    /// Blocks in the data area.
    pub n_blocks: u64,
    /// Failure group (§6.2): replicas of a block go to different ones.
    pub fg: u32,
    /// Storage pool (§10.1).
    pub pool: u16,
    pub usage: tess_format::desc::DiskUsage,
    /// New blocks go only to `Ready` disks (an emptying or removed disk
    /// keeps the blocks it has until they are moved).
    pub status: tess_format::desc::DiskStatus,
    /// Repair generations (`DiskEntry::repair_gen`, §12.4).
    pub rgen: u64,
}

impl Disk {
    /// Whether new blocks for `u` may go to this disk.
    pub fn takes(&self, u: Use) -> bool {
        use tess_format::desc::{DiskStatus, DiskUsage};
        if self.status != DiskStatus::Ready {
            return false;
        }
        match u {
            Use::Meta => {
                self.pool == 0
                    && matches!(
                        self.usage,
                        DiskUsage::MetadataOnly | DiskUsage::DataAndMetadata
                    )
            }
            Use::Data(p) => {
                self.pool == p
                    && matches!(self.usage, DiskUsage::DataOnly | DiskUsage::DataAndMetadata)
            }
        }
    }
}

/// A storage pool as the core uses it (§7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pool {
    pub id: u16,
    pub flags: u16,
    pub name: [u8; 32],
}

/// Inode spaces (§16.2) and their copy targets (§16.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Spaces {
    /// Copy targets of the inode spaces with fileset snapshots: `(space,
    /// id)` by space, the newer of the space's newest valid snapshot and
    /// `snap_cow`. Every other inode copies into `snap_cow`.
    pub cow: Vec<(u32, u64)>,
    /// The inode space of every fileset outside space 0: `(fileset,
    /// space)` by fileset.
    pub filesets: Vec<(u32, u32)>,
    /// Sorted ids of filesets currently unlinked (`fset_flags::UNLINKED`).
    pub unlinked: Vec<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Geometry {
    pub fs_id: [u8; 16],
    pub fs_id_lo: u64,
    pub block_shift: u8,
    /// log2 of regular-file data block size (`16..=24`, §7.6).
    pub data_block_shift: u8,
    pub sub_shift: u8,
    pub inode_size: usize,
    pub n_regions: u32,
    pub n_ino_regions: u32,
    pub log_slots: u32,
    pub hash_salt: [u8; 16],
    /// Block 0 of the inode file (descriptor `inode_file_root`); holds
    /// inodes `0..inodes_per_block`, including inode 1 whose tail maps the
    /// rest of the inode file.
    /// Block 0 of the inode file, every copy.
    pub ifile_root: BlockPtr,
    /// Sorted by index, indices `1..=n`.
    pub disks: Vec<Disk>,
    /// Copies of metadata blocks and default copies of new files' data
    /// (§12, `def_repl_*`), and the most a block may have (`max_repl_*`,
    /// fixed at mkfs).
    pub repl_meta: u8,
    pub repl_data: u8,
    pub max_repl_meta: u8,
    pub max_repl_data: u8,
    /// Copies of each log slot's journal (§8).
    pub log_copies: u8,
    /// Pools by id (the pool table).
    pub pools: Vec<Pool>,
    /// Snapshot epoch: new blocks get it as their birth (the largest
    /// snapshot id ever handed out, §16.1).
    pub snap_epoch: u64,
    /// Id of the newest valid snapshot (0: none). Blocks born before it
    /// are shared with it: copied on write, kept when dropped. Inode
    /// records not copied since it go to its shadow file first.
    pub snap_cow: u64,
    /// Inode spaces and their copy targets; `None` without filesets
    /// outside space 0 or fileset snapshots (boxed: the geometry is built
    /// in kernel stack frames).
    pub spaces: Option<alloc::boxed::Box<Spaces>>,
    /// Snapshots by increasing id.
    pub snaps: Vec<Snap>,
}

impl Geometry {
    /// Whether a snapshot is the copy target of some inode (§16.1).
    pub fn snap_any(&self) -> bool {
        self.snap_cow != 0 || self.cow_spaces()
    }

    /// Whether some fileset is outside space 0 (§16.2).
    pub fn fileset_spaces(&self) -> bool {
        self.spaces.as_ref().is_some_and(|s| !s.filesets.is_empty())
    }

    /// Whether some space has fileset snapshots (§16.1).
    pub fn cow_spaces(&self) -> bool {
        self.spaces.as_ref().is_some_and(|s| !s.cow.is_empty())
    }

    /// The inode space of fileset `f` (§16.2).
    pub fn space_of_fileset(&self, f: u32) -> u32 {
        let Some(s) = &self.spaces else {
            return 0;
        };
        s.filesets
            .binary_search_by_key(&f, |(x, _)| *x)
            .ok()
            .and_then(|i| s.filesets.get(i))
            .map_or(0, |(_, sp)| *sp)
    }

    /// The copy target of an inode of space `space` (§16.1).
    pub fn cow_of_space(&self, space: u32) -> u64 {
        let Some(s) = self.spaces.as_ref().filter(|_| space != 0) else {
            return self.snap_cow;
        };
        s.cow
            .binary_search_by_key(&space, |(x, _)| *x)
            .ok()
            .and_then(|i| s.cow.get(i))
            .map_or(self.snap_cow, |(_, id)| *id)
    }

    /// Whether fileset `f` is currently unlinked (§16.2).
    pub fn is_fileset_unlinked(&self, f: u32) -> bool {
        f != 0
            && self
                .spaces
                .as_ref()
                .is_some_and(|s| s.unlinked.binary_search(&f).is_ok())
    }

    /// Set the copy targets of the spaces (`cow`) or the spaces of the
    /// filesets (`filesets`), whichever is given.
    pub fn set_spaces(&mut self, cow: Option<Vec<(u32, u64)>>, filesets: Option<Vec<(u32, u32)>>) {
        let mut s = self.spaces.take().map(|b| *b).unwrap_or_default();
        if let Some(c) = cow {
            s.cow = c;
        }
        if let Some(f) = filesets {
            s.filesets = f;
        }
        self.spaces = (!s.cow.is_empty() || !s.filesets.is_empty() || !s.unlinked.is_empty())
            .then(|| alloc::boxed::Box::new(s));
    }

    /// Set the sorted list of unlinked fileset ids (§16.2).
    pub fn set_unlinked_filesets(&mut self, unlinked: Vec<u32>) {
        let mut s = self.spaces.take().map(|b| *b).unwrap_or_default();
        s.unlinked = unlinked;
        self.spaces = (!s.cow.is_empty() || !s.filesets.is_empty() || !s.unlinked.is_empty())
            .then(|| alloc::boxed::Box::new(s));
    }

    pub fn block_size(&self) -> usize {
        1 << self.block_shift
    }

    /// Regular-file data block size (`64 KiB..=16 MiB`, §7.6).
    pub fn data_block_size(&self) -> u64 {
        1u64 << self.data_block_shift.max(self.block_shift)
    }

    /// Data subblock size (`data_block_size / 32`, §7.6).
    pub fn data_sub_size(&self) -> u64 {
        self.data_block_size() >> self.sub_shift
    }

    /// Number of 64 KiB system blocks covered by one full data block (`1..=256`).
    pub fn data_block_mult(&self) -> u64 {
        1u64 << self.data_block_shift.saturating_sub(self.block_shift)
    }

    /// Number of 2 KiB system subblocks in one full data block (`32..=8192`).
    pub fn data_block_sys_subs(&self) -> u16 {
        (u64::from(self.subs_per_block()) * self.data_block_mult()) as u16
    }

    pub fn subs_per_block(&self) -> u32 {
        1 << self.sub_shift
    }

    pub fn sub_size(&self) -> u64 {
        1 << (self.block_shift - self.sub_shift)
    }

    /// Inode record unit (`TokenKey::InodeRec`) holding inode `ino`'s record.
    pub fn rec_unit(&self, ino: u64) -> u64 {
        ino * self.inode_size as u64 / self.sub_size()
    }

    pub fn inodes_per_block(&self) -> u64 {
        (self.block_size() / self.inode_size) as u64
    }

    pub fn disk(&self, index: u32) -> Result<&Disk, FsError> {
        self.disks
            .iter()
            .find(|d| d.index == index)
            .ok_or(FsError::Corrupt)
    }

    /// Address of physical block `block` of disk `disk`.
    pub fn block_addr(&self, disk: u32, block: u64) -> DiskAddr {
        DiskAddr::new(disk, block << self.sub_shift)
    }

    /// Address of subblock `sub_off` inside physical block `block` of `disk`.
    pub fn sub_addr(&self, disk: u32, block: u64, sub_off: u32) -> DiskAddr {
        DiskAddr::new(disk, (block << self.sub_shift) + u64::from(sub_off))
    }

    /// Physical block number of a block-aligned address.
    pub fn addr_block(&self, a: DiskAddr) -> Result<u64, FsError> {
        if a.sub & (u64::from(self.subs_per_block()) - 1) != 0 {
            return Err(FsError::Corrupt);
        }
        Ok(a.sub >> self.sub_shift)
    }

    /// `(physical_block, sub_offset)` of `a` spanning `nsub` subblocks within
    /// one physical block on `a.disk`.
    pub fn addr_sub(&self, a: DiskAddr, nsub: u16) -> Result<(u64, u32), FsError> {
        let s = self.subs_per_block();
        if nsub == 0 || u32::from(nsub) > s {
            return Err(FsError::Corrupt);
        }
        let d = self.disk(a.disk)?;
        let block = a.sub >> self.sub_shift;
        if block >= d.n_blocks {
            return Err(FsError::Corrupt);
        }
        let sub_off = (a.sub & (u64::from(s) - 1)) as u32;
        if sub_off.checked_add(u32::from(nsub)).is_none_or(|e| e > s) {
            return Err(FsError::Corrupt);
        }
        Ok((block, sub_off))
    }

    /// `(first_physical_block, sub_offset, n_sys_blocks)` of `a` spanning
    /// `nsub` system subblocks: either `1..=subs_per_block` subblocks inside
    /// one 64 KiB system block, or a block-aligned run of `k = nsub / subs_per_block`
    /// contiguous 64 KiB system blocks (large data block / fragment, §7.6).
    pub fn addr_span(&self, a: DiskAddr, nsub: u16) -> Result<(u64, u32, u64), FsError> {
        let s = self.subs_per_block();
        if u32::from(nsub) <= s {
            let (block, sub_off) = self.addr_sub(a, nsub)?;
            return Ok((block, sub_off, 1));
        }
        if !u32::from(nsub).is_multiple_of(s) {
            return Err(FsError::Corrupt);
        }
        let block = self.addr_block(a)?;
        let k = u64::from(nsub) / u64::from(s);
        let d = self.disk(a.disk)?;
        if block.checked_add(k).is_none_or(|e| e > d.n_blocks) {
            return Err(FsError::Corrupt);
        }
        Ok((block, 0, k))
    }

    /// Absolute byte offset of an address on its NSD.
    pub fn byte_off(&self, a: DiskAddr) -> Result<u64, FsError> {
        let d = self.disk(a.disk)?;
        if a.sub >> self.sub_shift >= d.n_blocks {
            return Err(FsError::Corrupt);
        }
        Ok(d.data_start + a.sub * self.sub_size())
    }

    /// Address of an absolute byte offset (must be subblock-aligned).
    pub fn addr_of(&self, disk: u32, off: u64) -> Result<DiskAddr, FsError> {
        let d = self.disk(disk)?;
        let rel = off.checked_sub(d.data_start).ok_or(FsError::Corrupt)?;
        if rel % self.sub_size() != 0 {
            return Err(FsError::Corrupt);
        }
        Ok(DiskAddr::new(disk, rel / self.sub_size()))
    }

    /// Blocks `[first, end)` of `disk` that belong to allocation region `r`
    /// (§7.7: region `k` holds blocks `[k·B/n, (k+1)·B/n)` of every disk).
    pub fn region_blocks(&self, disk: &Disk, r: u32) -> (u64, u64) {
        let n = u128::from(self.n_regions);
        let b = u128::from(disk.n_blocks);
        let first = (u128::from(r) * b / n) as u64;
        let end = ((u128::from(r) + 1) * b / n) as u64;
        (first, end)
    }

    /// Region holding physical block `block` of `disk`.
    pub fn block_region(&self, disk: &Disk, block: u64) -> Result<u32, FsError> {
        if block >= disk.n_blocks {
            return Err(FsError::Corrupt);
        }
        let guess =
            (u128::from(block) * u128::from(self.n_regions) / u128::from(disk.n_blocks)) as u32;
        for r in [guess.saturating_sub(1), guess, guess.saturating_add(1)] {
            let (first, end) = self.region_blocks(disk, r);
            if (first..end).contains(&block) {
                return Ok(r);
            }
        }
        Err(FsError::Corrupt)
    }

    /// Blocks one alloc map segment can describe.
    pub fn seg_capacity(&self) -> u64 {
        let payload = self.block_size() - tess_format::block::MIN_META_BLOCK;
        u64::from(tess_format::region::SegmentInfo::max_blocks(
            payload,
            self.sub_shift,
        ))
    }

    /// Segments per region of `disk` (every region of a disk spans at
    /// most `ceil(n_blocks / n_regions)` blocks).
    pub fn segs_per_region(&self, disk: &Disk) -> u64 {
        disk.n_blocks
            .div_ceil(u64::from(self.n_regions))
            .div_ceil(self.seg_capacity())
            .max(1)
    }

    /// First logical block of `disk`'s segments in its pool's alloc map:
    /// the disks of a pool follow each other in index order, each with
    /// `n_regions × segs_per_region` blocks. Adding a disk (a higher
    /// index) leaves every other disk's segments where they are.
    fn seg_base(&self, disk: &Disk) -> u64 {
        self.disks
            .iter()
            .filter(|d| d.pool == disk.pool && d.index < disk.index)
            .map(|d| u64::from(self.n_regions) * self.segs_per_region(d))
            .sum()
    }

    /// Alloc map file and logical block holding segment `k` of
    /// `(region, disk)`.
    pub fn seg_logical(&self, region: u32, disk: u32, k: u64) -> Result<(u64, u64), FsError> {
        let d = self.disk(disk)?;
        let segs = self.segs_per_region(d);
        if k >= segs || region >= self.n_regions {
            return Err(FsError::Corrupt);
        }
        Ok((
            sysino::ALLOC_MAP + u64::from(d.pool),
            self.seg_base(d) + u64::from(region) * segs + k,
        ))
    }

    /// Region of alloc map block `logical` of pool `pool`'s map.
    pub fn seg_region(&self, pool: u16, logical: u64) -> Option<u32> {
        let mut base = 0;
        for d in self.disks.iter().filter(|d| d.pool == pool) {
            let segs = self.segs_per_region(d);
            let n = u64::from(self.n_regions) * segs;
            if logical < base + n {
                return u32::try_from((logical - base) / segs).ok();
            }
            base += n;
        }
        None
    }

    /// Pools in use (with a pool table entry).
    pub fn pool_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.pools.iter().map(|p| p.id)
    }

    /// Pool named `name`.
    pub fn pool_by_name(&self, name: &[u8]) -> Option<u16> {
        self.pools
            .iter()
            .find(|p| p.name.split(|c| *c == 0).next() == Some(name))
            .map(|p| p.id)
    }

    /// The pool new files go to unless a placement rule says otherwise.
    pub fn default_pool(&self) -> u16 {
        self.pools
            .iter()
            .find(|p| p.flags & tess_format::systab::pool_flags::DEFAULT_PLACEMENT != 0)
            .map_or(0, |p| p.id)
    }

    /// The fast-tier pool for per-file offset tiering (§6.3, §17.2), if any.
    pub fn fast_tier_pool(&self) -> Option<u16> {
        self.pools
            .iter()
            .find(|p| p.flags & tess_format::systab::pool_flags::FAST_TIER != 0)
            .map(|p| p.id)
    }

    /// Inode alloc region holding `ino`.
    pub fn ino_region(&self, ino: u64) -> Result<u32, FsError> {
        let r = ino / u64::from(INOS_PER_REGION);
        if r >= u64::from(self.n_ino_regions) {
            return Err(FsError::Corrupt);
        }
        Ok(r as u32)
    }

    pub fn max_ino(&self) -> u64 {
        u64::from(self.n_ino_regions) * u64::from(INOS_PER_REGION)
    }

    /// Metadata reserve on pool 0 (`system`, §10.6): `1/64` of usable metadata
    /// blocks, clamped to `RESERVE_BLOCKS..=4096` (and at most half of tiny
    /// test disks) so file data on `dataAndMetadata` disks never starves
    /// metadata allocations.
    pub fn pool0_meta_reserve(&self) -> u64 {
        let hdr = super::mkfs::DESC_AREA.div_ceil(self.block_size() as u64);
        let total: u64 = self
            .disks
            .iter()
            .filter(|d| d.takes(Use::Meta))
            .map(|d| d.n_blocks.saturating_sub(hdr))
            .sum();
        if total == 0 {
            return 0;
        }
        (total / 64)
            .clamp(super::alloc::RESERVE_BLOCKS, 4096)
            .min(total / 2)
    }
}

/// The descriptor set (§7.2, as GPFS): of the disks that can hold it
/// (ready, not down), five if they span five failure groups, else three
/// if there are three, else every one (one or two). On as many failure
/// groups as possible: the disks of `keep` first, then a disk of each
/// failure group not in the set yet, then others (by index).
pub fn pick_desc_set(
    geo: &Geometry,
    down: &alloc::collections::BTreeSet<u32>,
    keep: &[u32],
) -> Vec<u32> {
    use tess_format::desc::DiskStatus;
    let ready: Vec<&Disk> = geo
        .disks
        .iter()
        .filter(|d| d.status == DiskStatus::Ready)
        .collect();
    let ok: Vec<&Disk> = ready
        .into_iter()
        .filter(|d| !down.contains(&d.index))
        .collect();
    let mut fgs: Vec<u32> = ok.iter().map(|d| d.fg).collect();
    fgs.sort_unstable();
    fgs.dedup();
    let want = if fgs.len() >= 5 {
        5
    } else if ok.len() >= 3 {
        3
    } else {
        ok.len()
    };
    let mut set: Vec<u32> = Vec::new();
    for k in keep {
        if set.len() < want && ok.iter().any(|d| d.index == *k) && !set.contains(k) {
            set.push(*k);
        }
    }
    let fg_of = |i: u32| ok.iter().find(|d| d.index == i).map_or(0, |d| d.fg);
    for d in &ok {
        if set.len() < want && !set.contains(&d.index) && !set.iter().any(|s| fg_of(*s) == d.fg) {
            set.push(d.index);
        }
    }
    for d in &ok {
        if set.len() < want && !set.contains(&d.index) {
            set.push(d.index);
        }
    }
    set
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn geo(blocks: &[u64]) -> Geometry {
        Geometry {
            fs_id: [1; 16],
            fs_id_lo: 0x0101_0101_0101_0101,
            block_shift: 16,
            data_block_shift: 16,
            sub_shift: 5,
            inode_size: 4096,
            n_regions: 64,
            n_ino_regions: 16,
            log_slots: 8,
            hash_salt: [2; 16],
            ifile_root: BlockPtr::NULL,
            disks: blocks
                .iter()
                .enumerate()
                .map(|(i, b)| Disk {
                    index: i as u32 + 1,
                    data_start: 1 << 20,
                    n_blocks: *b,
                    fg: i as u32 + 1,
                    pool: (i % 2) as u16,
                    usage: tess_format::desc::DiskUsage::DataAndMetadata,
                    status: tess_format::desc::DiskStatus::Ready,
                    rgen: 0,
                })
                .collect(),
            repl_meta: 1,
            repl_data: 1,
            max_repl_meta: 1,
            max_repl_data: 1,
            log_copies: 1,
            pools: Vec::new(),
            snap_epoch: 0,
            snap_cow: 0,
            spaces: None,
            snaps: Vec::new(),
        }
    }

    #[test]
    fn alloc_map_layout_is_stable_and_invertible() {
        let mut g = geo(&[327_664, 655_344, 1000]);
        let all = |g: &Geometry| {
            let mut v = Vec::new();
            for d in &g.disks {
                for r in 0..g.n_regions {
                    for k in 0..g.segs_per_region(d) {
                        let (ino, l) = g.seg_logical(r, d.index, k).unwrap();
                        assert_eq!(g.seg_region(d.pool, l), Some(r));
                        v.push((d.index, r, k, ino, l));
                    }
                }
            }
            v
        };
        let before = all(&g);
        // Logical blocks are unique per map file.
        let mut seen = alloc::collections::BTreeSet::new();
        for (_, _, _, ino, l) in &before {
            assert!(seen.insert((*ino, *l)));
        }
        // Adding disks keeps every existing segment where it is.
        g.disks.push(Disk {
            index: 4,
            n_blocks: 2_000_000,
            ..g.disks[0]
        });
        g.disks.push(Disk {
            index: 5,
            n_blocks: 10,
            ..g.disks[1]
        });
        let after = all(&g);
        for x in &before {
            assert!(after.contains(x));
        }
        assert!(g.seg_logical(0, 1, g.segs_per_region(&g.disks[0])).is_err());
    }

    #[test]
    fn regions_partition_every_disk() {
        let g = geo(&[327_664, 655_344, 1000]);
        for d in &g.disks {
            let mut next = 0;
            for r in 0..g.n_regions {
                let (f, e) = g.region_blocks(d, r);
                assert_eq!(f, next);
                assert!(e - f <= g.segs_per_region(d) * g.seg_capacity());
                for b in [f, e.saturating_sub(1)] {
                    if b < e {
                        assert_eq!(g.block_region(d, b).unwrap(), r);
                    }
                }
                next = e;
            }
            assert_eq!(next, d.n_blocks);
        }
        assert!(g.block_region(&g.disks[2], 1000).is_err());
    }

    #[test]
    fn addresses_roundtrip() {
        let g = geo(&[1000]);
        let a = g.block_addr(1, 17);
        let off = g.byte_off(a).unwrap();
        assert_eq!(off, (1 << 20) + 17 * 65536);
        assert_eq!(g.addr_of(1, off).unwrap(), a);
        assert_eq!(g.addr_block(a).unwrap(), 17);
        assert!(g.byte_off(g.block_addr(1, 1000)).is_err());
        assert!(g.addr_of(1, off + 1).is_err());
    }
}

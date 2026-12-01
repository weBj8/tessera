//! `mkfs`: lay out a new file system over a set of labelled NSDs (§18).
//!
//! Produces the complete list of writes; the caller performs them through
//! whatever NSD access path it has. Layout:
//!
//! - every disk: the first 1 MiB of the data area is the descriptor area
//!   (slots A and B, §7.2), written on the descriptor set;
//! - disk 1: inode file block(s), disk/pool/journal tables, the root
//!   directory, the inode alloc map and the block alloc map;
//! - journal of log slot `s`: contiguous on disk `s mod n + 1`, zeroed;
//! - labels are rewritten last with the file system id and disk index.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use tess_format::addr::{BlockPtr, DiskAddr};
use tess_format::block::{self, BlockHeader, BlockTrailer, BlockType};
use tess_format::desc::{
    DESC_BLOCK_SIZE, DiskAvail, DiskEntry, DiskStatus, DiskUsage, FsDescriptor, FsState,
};
use tess_format::dir::DirBlock;
use tess_format::inode::{self, DiskInode, Ts, iflags, mode, ptrs_per_ind, tail_ptr_count};
use tess_format::inomap::{INOS_PER_REGION, InoMap, InoState};
use tess_format::label::{NsdLabel, label_offsets};
use tess_format::region::{Segment, SegmentInfo};
use tess_format::systab::{JournalSlot, PoolEntry, SlotState, encode_table, pool_flags};
use tess_format::{FORMAT_VERSION, Fixed};

use super::bmap::ind_logical;
use super::cache::{Alts, Loc};
use super::geo::{Disk, Geometry, MAX_LOG_SLOTS, MAX_POOLS, sysino};
use super::ops::DESC_SLOT_B;
use super::{FsError, IoReq, copies_ptr};

/// Size of the descriptor area at the start of every data area.
pub const DESC_AREA: u64 = 1 << 20;

/// Minimum, automatic-default ceiling and format maximum of inode allocation
/// map regions (`16` = 1,048,576 inodes; `1,024` = 67,108,864 inodes;
/// `1,048,576` = 2^36 inodes, §7.5).
pub const MIN_INO_REGIONS: u32 = 16;
pub const AUTO_MAX_INO_REGIONS: u32 = 1024;
pub const MAX_INO_REGIONS: u32 = 1 << 20;

/// Automatic `n_ino_regions` when `Mkfs` leaves it 0 (§7.5): one inode per
/// 64 KiB of usable file system capacity (one 65,536-inode region per 4 GiB),
/// at least [`MIN_INO_REGIONS`], at most 1/128 of effective metadata blocks
/// and [`AUTO_MAX_INO_REGIONS`].
pub fn default_ino_regions(disks: &[MkfsDisk], block_shift: u8, repl_meta: u8) -> u32 {
    let bs = 1u64 << block_shift;
    let mut total_bytes = 0u64;
    let mut meta_blocks = 0u64;
    for d in disks {
        let bytes = d.label.data_end.saturating_sub(d.label.data_start);
        if d.usage != DiskUsage::DescOnly {
            total_bytes = total_bytes.saturating_add(bytes);
        }
        if d.pool == 0
            && matches!(
                d.usage,
                DiskUsage::MetadataOnly | DiskUsage::DataAndMetadata
            )
        {
            meta_blocks = meta_blocks.saturating_add(bytes / bs);
        }
    }
    let eff_meta = meta_blocks / u64::from(repl_meta.max(1));
    let meta_cap =
        (eff_meta / 128).clamp(u64::from(MIN_INO_REGIONS), u64::from(AUTO_MAX_INO_REGIONS));
    let by_size = (total_bytes / (64 * 1024 * u64::from(INOS_PER_REGION)))
        .clamp(u64::from(MIN_INO_REGIONS), u64::from(AUTO_MAX_INO_REGIONS));
    by_size.min(meta_cap) as u32
}

#[derive(Debug, Clone)]
pub struct MkfsParams {
    pub fs_id: [u8; 16],
    pub name: [u8; 64],
    pub hash_salt: [u8; 16],
    pub block_shift: u8,
    /// log2 of regular-file data block size (`16..=24`, i.e., `64 KiB..=16 MiB`, §7.6).
    pub data_block_shift: u8,
    pub sub_shift: u8,
    pub inode_size: u32,
    pub n_regions: u32,
    pub n_ino_regions: u32,
    pub log_slots: u32,
    pub journal_bytes: u64,
    pub now_ns: u64,
    /// Copies of every metadata block and default copies of new files'
    /// data blocks (§12, GPFS `-m`/`-r`), and the most a block may
    /// ever have (`-M`/`-R`, fixed).
    pub repl_meta: u8,
    pub repl_data: u8,
    pub max_repl_meta: u8,
    pub max_repl_data: u8,
    /// Copies of each log slot's journal (§8; 0: auto `min(2, metadata FGs)`).
    pub log_copies: u8,
    /// Storage pools, pool `i` is `pools[i]`; pool 0 is `system` (§10.1).
    pub pools: Vec<PoolSpec>,
    /// Pool new files go to (§17).
    pub default_pool: u16,
    /// Optional fast-tier pool (§6.3, §17.2).
    pub fast_tier_pool: Option<u16>,
    /// Keep quotas (§16.3): make the quota files. Off by default, as in
    /// GPFS (`mmcrfs -Q no`): every create and allocation charges three
    /// ledgers otherwise. `tess-tools quota on` turns them on later.
    pub quota: bool,
    /// Opt-in per-file-system data block CRC32C (`INCOMPAT_DATA_CSUM`, §7.6).
    pub data_csum: bool,
}

/// A storage pool to create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolSpec {
    pub name: Vec<u8>,
}

impl MkfsParams {
    /// Defaults: 64 KiB blocks of 32 subblocks (2 KiB), 1 KiB inodes, 64
    /// regions, 16 inode regions (1 M inodes), 16 MiB journals. Directory
    /// blocks are whole file system blocks, and a directory block payload
    /// is limited to 64 KiB, so blocks are at most 64 KiB.
    pub fn new(
        fs_id: [u8; 16],
        name: &[u8],
        hash_salt: [u8; 16],
        log_slots: u32,
        now_ns: u64,
    ) -> Self {
        let mut n = [0u8; 64];
        let len = name.len().min(64);
        if let (Some(d), Some(s)) = (n.get_mut(..len), name.get(..len)) {
            d.copy_from_slice(s);
        }
        Self {
            fs_id,
            name: n,
            hash_salt,
            block_shift: 16,
            data_block_shift: 16,
            sub_shift: 5,
            inode_size: 1024,
            n_regions: 64,
            n_ino_regions: 16,
            log_slots,
            journal_bytes: 16 << 20,
            now_ns,
            repl_meta: 1,
            repl_data: 1,
            max_repl_meta: 1,
            max_repl_data: 1,
            log_copies: 0,
            pools: vec![PoolSpec {
                name: b"system".to_vec(),
            }],
            default_pool: 0,
            fast_tier_pool: None,
            quota: false,
            data_csum: false,
        }
    }
}

/// One logical disk to format, with the current label of its first NSD.
#[derive(Debug, Clone)]
pub struct MkfsDisk {
    pub label: NsdLabel,
    /// Failure group.
    pub fg: u32,
    /// Storage pool (index into [`MkfsParams::pools`]).
    pub pool: u16,
    pub usage: DiskUsage,
}

impl MkfsDisk {
    pub fn new(label: NsdLabel, fg: u32) -> Self {
        Self {
            label,
            fg,
            pool: 0,
            usage: DiskUsage::DataAndMetadata,
        }
    }

    fn data_end(&self) -> u64 {
        self.label.data_end
    }
}

struct Builder {
    geo: Geometry,
    /// The disks of each metadata copy (copy `i` on `copy_disks[i]`, each
    /// of another failure group; §12).
    copy_disks: Vec<u32>,
    /// Next free block per disk (sequential allocation).
    next: Vec<u64>,
    /// Allocated blocks per disk.
    used: Vec<Vec<(u64, u64)>>,
    units: BTreeMap<Loc, Vec<u8>>,
    inodes: BTreeMap<u64, (DiskInode, Vec<BlockPtr>)>,
}

impl Builder {
    fn alloc(&mut self, disk: u32, n: u64) -> Result<DiskAddr, FsError> {
        let i = (disk - 1) as usize;
        let d = *self.geo.disks.get(i).ok_or(FsError::Inval)?;
        let next = self.next.get_mut(i).ok_or(FsError::Inval)?;
        if *next + n > d.n_blocks {
            return Err(FsError::NoSpace);
        }
        let b = *next;
        *next += n;
        self.used.get_mut(i).ok_or(FsError::Inval)?.push((b, b + n));
        Ok(self.geo.block_addr(disk, b))
    }

    fn loc(&self, a: DiskAddr) -> Result<Loc, FsError> {
        Ok(Loc::new(a.disk, self.geo.byte_off(a)?))
    }

    /// `n` consecutive metadata blocks with every copy: copy `i` of block
    /// `k` is block `k` of the run on `copy_disks[i]`.
    fn alloc_meta_run(&mut self, n: u64) -> Result<Vec<BlockPtr>, FsError> {
        let mut runs = Vec::new();
        for d in self.copy_disks.clone() {
            runs.push(self.alloc(d, n)?);
        }
        let sub = u64::from(self.geo.subs_per_block());
        Ok((0..n)
            .map(|k| {
                let a: Vec<DiskAddr> = runs
                    .iter()
                    .map(|r| DiskAddr::new(r.disk, r.sub + k * sub))
                    .collect();
                copies_ptr(&self.geo, &a)
            })
            .collect())
    }

    /// The allocation map segments' blocks, one file per pool: one slot
    /// per (disk, region, segment), in the order of
    /// `Geometry::seg_logical`.
    #[inline(never)]
    #[allow(clippy::type_complexity)]
    fn alloc_maps(
        &mut self,
        n_pools: usize,
        n_regions: u32,
    ) -> Result<Vec<Vec<Option<(BlockPtr, SegmentInfo)>>>, FsError> {
        let b = self;
        let sub_shift = b.geo.sub_shift;
        let cap = b.geo.seg_capacity();
        let mut amaps: Vec<Vec<Option<(BlockPtr, SegmentInfo)>>> = alloc::vec![Vec::new(); n_pools];
        for d in b.geo.disks.clone() {
            let segs = b.geo.segs_per_region(&d);
            for r in 0..n_regions {
                let (first, end) = b.geo.region_blocks(&d, r);
                for k in 0..segs {
                    let sf = first + k * cap;
                    let (map, logical) = b.geo.seg_logical(r, d.index, k)?;
                    let v = amaps
                        .get_mut((map - sysino::ALLOC_MAP) as usize)
                        .ok_or(FsError::Corrupt)?;
                    if v.len() as u64 != logical {
                        return Err(FsError::Corrupt);
                    }
                    v.push(if sf < end {
                        let a = b.alloc_meta()?;
                        Some((
                            a,
                            SegmentInfo {
                                region: r,
                                disk: d.index,
                                first_block: sf,
                                n_blocks: (end - sf).min(cap) as u32,
                                sub_shift,
                            },
                        ))
                    } else {
                        None
                    });
                }
            }
        }
        Ok(amaps)
    }

    /// The journal blocks of every log slot: primary copy on metadata disk
    /// `s mod n_meta_disks` (for slot locality), additional copies (`1..log_copies`)
    /// on metadata disks in distinct failure groups (§8).
    #[inline(never)]
    fn journals(
        &mut self,
        slots: u32,
        jblocks: u64,
        meta_disks: &[u32],
        disks: &[MkfsDisk],
        log_copies: u8,
    ) -> Result<Vec<Vec<Option<BlockPtr>>>, FsError> {
        let mut journals = Vec::new();
        let sub_shift = self.geo.sub_shift;
        let n_meta = meta_disks.len();
        let copies = usize::from(log_copies.max(1));
        for s in 0..slots {
            let mut chosen: Vec<u32> = Vec::with_capacity(copies);
            let mut fgs: Vec<u32> = Vec::with_capacity(copies);
            for step in 0..n_meta {
                if chosen.len() >= copies {
                    break;
                }
                let disk = *meta_disks
                    .get((s as usize + step) % n_meta)
                    .ok_or(FsError::Inval)?;
                let fg = disks.get(disk as usize - 1).map_or(0, |x| x.fg);
                if !fgs.contains(&fg) {
                    fgs.push(fg);
                    chosen.push(disk);
                }
            }
            if chosen.len() < copies {
                return Err(FsError::Inval);
            }
            let mut bases = Vec::with_capacity(chosen.len());
            for &d in &chosen {
                bases.push((d, self.alloc(d, jblocks)?));
            }
            let mut blocks = Vec::with_capacity(jblocks as usize);
            for i in 0..jblocks {
                let addrs: Vec<DiskAddr> = bases
                    .iter()
                    .map(|&(d, a)| DiskAddr::new(d, a.sub + (i << sub_shift)))
                    .collect();
                blocks.push(Some(copies_ptr(&self.geo, &addrs)));
            }
            journals.push(blocks);
        }
        Ok(journals)
    }

    /// The allocation map segments, with every block allocated so far.
    #[inline(never)]
    fn segments(&mut self, amaps: &[Vec<Option<(BlockPtr, SegmentInfo)>>]) -> Result<(), FsError> {
        let used = self.used.clone();
        for (i, v) in amaps.iter().enumerate() {
            let map = sysino::ALLOC_MAP + i as u64;
            for (logical, x) in v.iter().enumerate() {
                let Some((a, info)) = *x else { continue };
                let ranges = used
                    .get((info.disk - 1) as usize)
                    .cloned()
                    .unwrap_or_default();
                let s = self.geo.subs_per_block();
                self.meta(a, BlockType::Alloc, map, logical as u64, 0, |pl| {
                    let mut seg = Segment::init(pl, info)?;
                    let (lo, hi) = (
                        info.first_block,
                        info.first_block + u64::from(info.n_blocks),
                    );
                    for (f, e) in ranges {
                        for blk in f.max(lo)..e.min(hi) {
                            seg.set_range((blk - lo) as u32, 0, s, true, false)?;
                        }
                    }
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    /// The inode file blocks, with every system inode record.
    #[inline(never)]
    fn ifile_blocks(&mut self, ifile: &[Option<BlockPtr>]) -> Result<(), FsError> {
        let isz = self.geo.inode_size;
        let ipb = self.geo.inodes_per_block();
        let inodes = core::mem::take(&mut self.inodes);
        for (lb, a) in ifile.iter().enumerate() {
            let Some(a) = a else { continue };
            let mut blk = vec![0u8; self.geo.block_size()];
            for (ino, (d, tails)) in inodes.range(lb as u64 * ipb..(lb as u64 + 1) * ipb) {
                let off = ((ino % ipb) as usize) * isz;
                let rec = blk.get_mut(off..off + isz).ok_or(FsError::Corrupt)?;
                for (i, t) in tails.iter().enumerate() {
                    inode::set_tail_ptr(rec, 0, i, t)?;
                }
                inode::write_record(rec, *ino, d)?;
            }
            self.put_unit(a, blk)?;
        }
        Ok(())
    }

    /// One metadata block with every copy.
    fn alloc_meta(&mut self) -> Result<BlockPtr, FsError> {
        self.alloc_meta_run(1)?.pop().ok_or(FsError::Corrupt)
    }

    /// Put unit `data` at every copy of `p`.
    fn put_unit(&mut self, p: &BlockPtr, data: Vec<u8>) -> Result<(), FsError> {
        for (_, a) in p.replicas() {
            let loc = self.loc(*a)?;
            self.units.insert(loc, data.clone());
        }
        Ok(())
    }

    /// A sealed metadata block.
    #[inline(never)]
    fn meta(
        &mut self,
        a: BlockPtr,
        t: BlockType,
        owner: u64,
        logical: u64,
        level: u8,
        f: impl FnOnce(&mut [u8]) -> Result<(), FsError>,
    ) -> Result<(), FsError> {
        let bs = self.geo.block_size();
        let mut b = vec![0u8; bs];
        let mut hdr = BlockHeader::new(t, self.geo.fs_id_lo, owner, 1, logical);
        hdr.level = level;
        f(b.get_mut(block::payload_range(bs)?)
            .ok_or(FsError::Corrupt)?)?;
        block::seal(&mut b, &hdr, &BlockTrailer::default())?;
        self.put_unit(&a, b)
    }

    /// Register a system inode whose data blocks are `blocks` (in logical
    /// order; holes as `None`), building indirect blocks as needed.
    #[inline(never)]
    fn file(
        &mut self,
        ino: u64,
        mut d: DiskInode,
        blocks: &[Option<BlockPtr>],
    ) -> Result<(), FsError> {
        let bs = self.geo.block_size();
        let isz = self.geo.inode_size;
        let tail = tail_ptr_count(isz, 0);
        let per = ptrs_per_ind(bs);
        let s = u64::from(self.geo.subs_per_block());
        let ptr = |a: &Option<BlockPtr>, _: &Geometry| a.unwrap_or(BlockPtr::NULL);
        d.nsub = blocks.iter().flatten().count() as u64 * s;
        let mut tails = vec![BlockPtr::NULL; tail];
        if blocks.len() <= tail {
            d.levels = 0;
            for (t, b) in tails.iter_mut().zip(blocks) {
                *t = ptr(b, &self.geo);
            }
        } else if blocks.len() <= tail * per {
            d.levels = 1;
            for (i, chunk) in blocks.chunks(per).enumerate() {
                let a = self.alloc_meta()?;
                d.nsub += s;
                let ptrs: Vec<BlockPtr> = chunk.iter().map(|b| ptr(b, &self.geo)).collect();
                self.meta(
                    a,
                    BlockType::Ind,
                    ino,
                    ind_logical((i * per) as u64, 1),
                    1,
                    |pl| {
                        for (j, p) in ptrs.iter().enumerate() {
                            let off = j * BlockPtr::SIZE;
                            p.to_bytes(
                                pl.get_mut(off..off + BlockPtr::SIZE)
                                    .ok_or(FsError::Corrupt)?,
                            )?;
                        }
                        Ok(())
                    },
                )?;
                *tails.get_mut(i).ok_or(FsError::TooBig)? = a;
            }
        } else {
            return Err(FsError::TooBig);
        }
        d.size = d.size.max(blocks.len() as u64 * bs as u64);
        self.inodes.insert(ino, (d, tails));
        Ok(())
    }
}

pub(crate) fn sys_inode(mode_: u32, now: Ts) -> DiskInode {
    DiskInode {
        mode: mode_,
        nlink: 1,
        atime: now,
        mtime: now,
        ctime: now,
        btime: now,
        generation: 1,
        repl_data: 1,
        repl_meta: 1,
        ..DiskInode::default()
    }
}

/// Lay out a file system over `disks` (disk index = position + 1).
pub fn mkfs(p: &MkfsParams, disks: &[MkfsDisk]) -> Result<Vec<IoReq>, FsError> {
    if disks.is_empty() || p.log_slots == 0 || p.log_slots > MAX_LOG_SLOTS {
        return Err(FsError::Inval);
    }
    let r = 1..=tess_format::MAX_REPL as u8;
    if !r.contains(&p.repl_meta)
        || !r.contains(&p.repl_data)
        || !r.contains(&p.max_repl_meta)
        || !r.contains(&p.max_repl_data)
        || p.repl_meta > p.max_repl_meta
        || p.repl_data > p.max_repl_data
    {
        return Err(FsError::Inval);
    }
    let bs = 1u64 << p.block_shift;
    let sub_size = bs >> p.sub_shift;
    if p.block_shift != 16
        || !(p.block_shift..=24).contains(&p.data_block_shift)
        || !(5..=10).contains(&p.sub_shift)
    {
        return Err(FsError::Inval);
    }
    // Pool 0 is `system`; every pool has a disk; only `system` disks hold
    // metadata; the default pool takes data.
    let n_pools = p.pools.len();
    if n_pools == 0
        || n_pools > usize::from(MAX_POOLS)
        || p.pools.first().map(|x| x.name.as_slice()) != Some(b"system")
        || p.pools
            .iter()
            .any(|x| x.name.is_empty() || x.name.len() > 32)
        || (0..n_pools).any(|i| !disks.iter().any(|d| usize::from(d.pool) == i))
        || disks.iter().any(|d| {
            usize::from(d.pool) >= n_pools
                || (d.usage == DiskUsage::DescOnly && d.pool != 0)
                || (d.pool != 0 && d.usage != DiskUsage::DataOnly)
        })
        || !disks.iter().any(|d| {
            d.pool == p.default_pool
                && matches!(d.usage, DiskUsage::DataOnly | DiskUsage::DataAndMetadata)
        })
        || p.fast_tier_pool.is_some_and(|ft| {
            !disks.iter().any(|d| {
                d.pool == ft && matches!(d.usage, DiskUsage::DataOnly | DiskUsage::DataAndMetadata)
            })
        })
    {
        return Err(FsError::Inval);
    }
    let meta_disks: Vec<u32> = disks
        .iter()
        .enumerate()
        .filter(|(_, d)| {
            d.pool == 0
                && matches!(
                    d.usage,
                    DiskUsage::MetadataOnly | DiskUsage::DataAndMetadata
                )
        })
        .map(|(i, _)| i as u32 + 1)
        .collect();
    if meta_disks.is_empty() {
        return Err(FsError::Inval);
    }
    if p.n_ino_regions == 0 || p.n_ino_regions > MAX_INO_REGIONS {
        return Err(FsError::Inval);
    }
    if !sub_size.is_multiple_of(u64::from(p.inode_size)) {
        // Inode records are cached and journaled per subblock, so a record
        // must never straddle two subblocks.
        return Err(FsError::Inval);
    }
    let mut meta_fgs: Vec<u32> = Vec::new();
    for &d in &meta_disks {
        let fg = disks.get(d as usize - 1).map_or(0, |x| x.fg);
        if !meta_fgs.contains(&fg) {
            meta_fgs.push(fg);
        }
    }
    let log_copies = if p.log_copies == 0 {
        meta_fgs.len().clamp(1, 2) as u8
    } else {
        p.log_copies
    };
    if !(1..=tess_format::MAX_REPL as u8).contains(&log_copies)
        || usize::from(log_copies) > meta_fgs.len()
    {
        return Err(FsError::Inval);
    }
    let fs_id_lo = tess_format::desc::fs_id_lo(&p.fs_id);
    let geo = Geometry {
        fs_id: p.fs_id,
        fs_id_lo,
        block_shift: p.block_shift,
        data_block_shift: p.data_block_shift,
        sub_shift: p.sub_shift,
        inode_size: p.inode_size as usize,
        n_regions: p.n_regions,
        n_ino_regions: p.n_ino_regions,
        log_slots: p.log_slots,
        hash_salt: p.hash_salt,
        ifile_root: BlockPtr::NULL,
        disks: disks
            .iter()
            .enumerate()
            .map(|(i, d)| Disk {
                index: i as u32 + 1,
                data_start: d.label.data_start,
                n_blocks: (d.data_end() - d.label.data_start) / bs,
                fg: d.fg,
                pool: d.pool,
                usage: d.usage,
                status: DiskStatus::Ready,
                rgen: 0,
            })
            .collect(),
        repl_meta: p.repl_meta,
        repl_data: p.repl_data,
        max_repl_meta: p.max_repl_meta,
        max_repl_data: p.max_repl_data,
        log_copies,
        pools: p
            .pools
            .iter()
            .enumerate()
            .map(|(i, x)| super::geo::Pool {
                id: i as u16,
                flags: pool_flags_of(i as u16, p.default_pool, p.fast_tier_pool),
                name: pool_name(&x.name),
            })
            .collect(),
        snap_epoch: 0,
        snap_cow: 0,
        spaces: None,
        snaps: Vec::new(),
    };
    build(p, disks, geo, &meta_disks, n_pools, bs)
}

/// The second half of [`mkfs`] (kept apart: kernel stack frames).
#[inline(never)]
fn build(
    p: &MkfsParams,
    disks: &[MkfsDisk],
    geo: Geometry,
    meta_disks: &[u32],
    n_pools: usize,
    bs: u64,
) -> Result<Vec<IoReq>, FsError> {
    let reserve = DESC_AREA.div_ceil(bs);
    // Metadata copies on disks of different failure groups: the first
    // metadata disk, then the next one of each new failure group.
    let mut copy_disks: Vec<u32> = Vec::new();
    for d in meta_disks {
        let fg = disks.get(*d as usize - 1).map_or(0, |x| x.fg);
        let taken = copy_disks
            .iter()
            .any(|c| disks.get(*c as usize - 1).map_or(0, |x| x.fg) == fg);
        if !taken && copy_disks.len() < usize::from(p.repl_meta) {
            copy_disks.push(*d);
        }
    }
    // As many failure groups as metadata copies (GPFS refuses too).
    if copy_disks.len() < usize::from(p.repl_meta) {
        return Err(FsError::Inval);
    }
    let mut b = alloc::boxed::Box::new(Builder {
        copy_disks,
        next: vec![reserve; disks.len()],
        used: disks.iter().map(|_| vec![(0, reserve)]).collect(),
        geo,
        units: BTreeMap::new(),
        inodes: BTreeMap::new(),
    });
    let now = Ts {
        sec: (p.now_ns / 1_000_000_000) as i64,
        nsec: (p.now_ns % 1_000_000_000) as u32,
    };

    // Inode file blocks for every system inode.
    let ipb = b.geo.inodes_per_block();
    let mut sys: Vec<u64> = vec![
        sysino::INODE_FILE,
        sysino::ROOT,
        sysino::DISKTAB,
        sysino::POOLTAB,
        sysino::JNLTAB,
        sysino::FSETTAB,
        sysino::QUOTA_USER,
        sysino::QUOTA_GROUP,
        sysino::QUOTA_FILESET,
        sysino::SNAPTAB,
        sysino::INO_ALLOC,
    ];
    sys.extend((0..u64::from(super::geo::SHADOW_FILES)).map(|s| sysino::SNAP_BASE + s));
    sys.extend((0..n_pools as u64).map(|i| sysino::ALLOC_MAP + i));
    sys.extend((0..u64::from(p.log_slots)).map(|s| sysino::JOURNAL_BASE + s));
    let ifile_len = sys.iter().map(|i| i / ipb).max().unwrap_or(0) + 1;
    let mut ifile: Vec<Option<BlockPtr>> = vec![None; ifile_len as usize];
    for i in &sys {
        let slot = ifile.get_mut((i / ipb) as usize).ok_or(FsError::Corrupt)?;
        if slot.is_none() {
            *slot = Some(b.alloc_meta()?);
        }
    }
    b.geo.ifile_root = ifile.first().copied().flatten().ok_or(FsError::Corrupt)?;

    let disktab = b.alloc_meta()?;
    let pooltab = b.alloc_meta()?;
    let jnltab = b.alloc_meta()?;
    let fsettab = b.alloc_meta()?;
    let snaptab = b.alloc_meta()?;
    let root = b.alloc_meta()?;
    let mut inomap = Vec::new();
    for _ in 0..p.n_ino_regions {
        inomap.push(Some(b.alloc_meta()?));
    }
    // Block alloc maps, one file per pool.
    let amaps = b.alloc_maps(n_pools, p.n_regions)?;
    // Journals.
    let jblocks = p.journal_bytes / bs;
    if jblocks == 0 {
        return Err(FsError::Inval);
    }
    // The log, then the slot's missed-update list (§12.4).
    let log_copies = b.geo.log_copies;
    let journals = b.journals(
        p.log_slots,
        jblocks + super::geo::MISSED_BLOCKS,
        meta_disks,
        disks,
        log_copies,
    )?;

    // System inodes (indirect blocks are allocated here, before the alloc
    // map bitmaps are filled).
    let t = SysBlocks {
        disktab,
        pooltab,
        jnltab,
        fsettab,
        snaptab,
        root,
    };
    sys_files(&mut b, now, p.quota, &t, &ifile, &inomap, &amaps, &journals)?;

    // Metadata blocks.
    sys_blocks(&mut b, p, disks, &t, &inomap, &sys)?;
    // Empty missed-update lists.
    for (s, blocks) in journals.iter().enumerate() {
        for k in 0..super::geo::MISSED_BLOCKS {
            let l = jblocks + k;
            let Some(Some(a)) = blocks.get(l as usize) else {
                return Err(FsError::Corrupt);
            };
            b.meta(
                *a,
                BlockType::Mul,
                sysino::JOURNAL_BASE + s as u64,
                l,
                0,
                |pl| {
                    Ok(encode_table::<tess_format::systab::MissedEntry>(
                        pl,
                        [].iter(),
                    )?)
                },
            )?;
        }
    }
    // Alloc map segments, now that every allocation is known.
    b.segments(&amaps)?;
    // Inode file blocks with every system inode record.
    b.ifile_blocks(&ifile)?;

    let tables = Tables {
        jnltab,
        disktab,
        pooltab,
    };
    finish_mkfs(b, p, disks, &tables, &journals, bs)
}

#[inline(never)]
fn finish_mkfs(
    mut b: alloc::boxed::Box<Builder>,
    p: &MkfsParams,
    disks: &[MkfsDisk],
    tables: &Tables,
    journals: &[Vec<Option<BlockPtr>>],
    bs: u64,
) -> Result<Vec<IoReq>, FsError> {
    let dblock = descriptor(p, disks, &b.geo, tables)?;

    let mut out = Vec::new();
    for blocks in journals {
        for p in blocks.iter().flatten() {
            for (_, a) in p.replicas() {
                out.push(IoReq::Zero {
                    loc: b.loc(*a)?,
                    len: bs,
                    alt: Alts::NONE,
                });
            }
        }
    }
    for (loc, data) in core::mem::take(&mut b.units) {
        out.push(IoReq::Write {
            loc,
            data,
            alt: Alts::NONE,
        });
    }
    let set = super::geo::pick_desc_set(&b.geo, &Default::default(), &[]);
    for d in b.geo.disks.iter().filter(|d| set.contains(&d.index)) {
        out.push(IoReq::Write {
            loc: Loc::new(d.index, d.data_start),
            data: dblock.clone(),
            alt: Alts::NONE,
        });
        out.push(IoReq::Zero {
            loc: Loc::new(d.index, d.data_start + DESC_SLOT_B),
            len: DESC_BLOCK_SIZE as u64,
            alt: Alts::NONE,
        });
    }
    labels(disks, p.fs_id, &mut out)?;
    Ok(out)
}

/// Register the system inodes of a new file system (kept out of [`mkfs`]:
/// each record is large, kernel stack frames are small).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn sys_files(
    b: &mut Builder,
    now: Ts,
    quota: bool,
    t: &SysBlocks,
    ifile: &[Option<BlockPtr>],
    inomap: &[Option<BlockPtr>],
    amaps: &[Vec<Option<(BlockPtr, SegmentInfo)>>],
    journals: &[Vec<Option<BlockPtr>>],
) -> Result<(), FsError> {
    let reg = mode::S_IFREG;
    b.file(sysino::INODE_FILE, sys_inode(reg, now), ifile)?;
    let mut rd = sys_inode(mode::S_IFDIR | 0o755, now);
    rd.nlink = 2;
    rd.parent_hint = sysino::ROOT;
    rd.flags = iflags::DIR_HASHED;
    b.file(sysino::ROOT, rd, &[Some(t.root)])?;
    for (ino, a) in [
        (sysino::DISKTAB, t.disktab),
        (sysino::POOLTAB, t.pooltab),
        (sysino::JNLTAB, t.jnltab),
        (sysino::FSETTAB, t.fsettab),
        (sysino::SNAPTAB, t.snaptab),
    ] {
        b.file(ino, sys_inode(reg, now), &[Some(a)])?;
    }
    // Shadow inode files of the snapshot slots and the quota files start
    // empty (§16.1, §16.3). Without quotas their records stay free.
    let quota: &[u64] = if quota {
        &[
            sysino::QUOTA_USER,
            sysino::QUOTA_GROUP,
            sysino::QUOTA_FILESET,
        ]
    } else {
        &[]
    };
    let empty = (0..u64::from(super::geo::SHADOW_FILES))
        .map(|s| sysino::SNAP_BASE + s)
        .chain(quota.iter().copied());
    for ino in empty {
        b.file(ino, sys_inode(reg, now), &[])?;
    }
    b.file(sysino::INO_ALLOC, sys_inode(reg, now), inomap)?;
    for (i, v) in amaps.iter().enumerate() {
        let blocks: Vec<Option<BlockPtr>> = v.iter().map(|x| x.map(|(a, _)| a)).collect();
        b.file(sysino::ALLOC_MAP + i as u64, sys_inode(reg, now), &blocks)?;
    }
    for (s, blocks) in journals.iter().enumerate() {
        b.file(sysino::JOURNAL_BASE + s as u64, sys_inode(reg, now), blocks)?;
    }
    Ok(())
}

/// The system tables' blocks of a new file system.
#[derive(Clone, Copy)]
struct SysBlocks {
    disktab: BlockPtr,
    pooltab: BlockPtr,
    jnltab: BlockPtr,
    fsettab: BlockPtr,
    snaptab: BlockPtr,
    root: BlockPtr,
}

/// Fill the system tables, the root directory and the inode maps (kept
/// out of [`mkfs`]: kernel stack frames).
#[inline(never)]
fn sys_blocks(
    b: &mut Builder,
    p: &MkfsParams,
    disks: &[MkfsDisk],
    t: &SysBlocks,
    inomap: &[Option<BlockPtr>],
    sys: &[u64],
) -> Result<(), FsError> {
    let SysBlocks {
        disktab,
        pooltab,
        jnltab,
        fsettab,
        snaptab,
        root,
    } = *t;
    let entries: Vec<DiskEntry> = disks
        .iter()
        .zip(b.geo.disks.clone())
        .map(|(d, g)| DiskEntry {
            nsd_id: d.label.nsd_id,
            pool: d.pool,
            usage: d.usage,
            avail: DiskAvail::Up,
            status: DiskStatus::Ready,
            fg: [d.fg, 0, 0],
            size_sub: g.n_blocks << p.sub_shift,
            repair_gen: 0,
            added_gen: 1,
        })
        .collect();
    b.meta(disktab, BlockType::DiskTab, sysino::DISKTAB, 0, 0, |pl| {
        Ok(encode_table(pl, entries.iter())?)
    })?;
    let pools: Vec<PoolEntry> = b
        .geo
        .pools
        .iter()
        .map(|x| PoolEntry {
            id: x.id,
            flags: x.flags,
            block_shift: p.block_shift,
            sub_shift: p.sub_shift,
            stripe_method: 0,
            alloc_map_ino: sysino::ALLOC_MAP + u64::from(x.id),
            n_regions: p.n_regions,
            name: x.name,
            created_ns: p.now_ns,
        })
        .collect();
    b.meta(pooltab, BlockType::PoolTab, sysino::POOLTAB, 0, 0, |pl| {
        Ok(encode_table(pl, pools.iter())?)
    })?;
    let slots: Vec<JournalSlot> = (0..p.log_slots)
        .map(|s| JournalSlot {
            slot: s as u16,
            state: SlotState::Clean,
            node_id: s + 1,
            journal_ino: sysino::JOURNAL_BASE + u64::from(s),
            size: p.journal_bytes,
            last_mount_ns: 0,
            last_clean_lsn: 0,
        })
        .collect();
    b.meta(jnltab, BlockType::JnlTab, sysino::JNLTAB, 0, 0, |pl| {
        Ok(encode_table(pl, slots.iter())?)
    })?;
    // Fileset 0: the whole file system from the root directory (§16.2).
    let root_fset = tess_format::systab::FilesetEntry {
        id: 0,
        flags: 0,
        root_ino: sysino::ROOT,
        parent: 0,
        created_ns: p.now_ns,
        name: fset_name(b"root"),
        ..tess_format::systab::FilesetEntry::default()
    };
    b.meta(fsettab, BlockType::FsetTab, sysino::FSETTAB, 0, 0, |pl| {
        Ok(encode_table(pl, [root_fset].iter())?)
    })?;
    // Snapshot table: the epoch record only (§16.1).
    let snap_meta = tess_format::systab::SnapshotEntry {
        id: 0,
        state: tess_format::systab::snap_state::META,
        slot: 0,
        space: 0,
        created_ns: 0,
        name: [0; 64],
    };
    b.meta(snaptab, BlockType::SnapTab, sysino::SNAPTAB, 0, 0, |pl| {
        Ok(encode_table(pl, [snap_meta].iter())?)
    })?;
    b.meta(root, BlockType::Dir, sysino::ROOT, 0, 0, |pl| {
        DirBlock::init(pl)?;
        Ok(())
    })?;
    for (r, a) in inomap.iter().enumerate() {
        let a = a.ok_or(FsError::Corrupt)?;
        let r = r as u32;
        let first = u64::from(r) * u64::from(INOS_PER_REGION);
        let sys_ = sys.to_vec();
        b.meta(
            a,
            BlockType::InoAlloc,
            sysino::INO_ALLOC,
            u64::from(r),
            0,
            |pl| {
                let mut m = InoMap::init(pl, r, first, INOS_PER_REGION)?;
                if r == 0 {
                    for ino in 0..sysino::FIRST_USER {
                        let st = if sys_.contains(&ino) {
                            InoState::Used
                        } else {
                            InoState::Reserved
                        };
                        m.set(ino, st)?;
                    }
                }
                Ok(())
            },
        )?;
    }
    Ok(())
}

/// Locations of the system tables named by the descriptor.
struct Tables {
    jnltab: BlockPtr,
    disktab: BlockPtr,
    pooltab: BlockPtr,
}

/// The sealed descriptor block. Kept out of line so its large locals do
/// not add to `mkfs`'s frame (kernel stacks are small).
#[inline(never)]
fn descriptor(
    p: &MkfsParams,
    disks: &[MkfsDisk],
    geo: &Geometry,
    t: &Tables,
) -> Result<Vec<u8>, FsError> {
    let desc = FsDescriptor {
        fs_id: p.fs_id,
        cluster_id: disks.first().map_or([0; 16], |d| d.label.cluster_id),
        name: p.name,
        desc_gen: 1,
        format_version: FORMAT_VERSION,
        compat: 0,
        ro_compat: 0,
        incompat: (if p.fast_tier_pool.is_some() {
            tess_format::desc::features::INCOMPAT_TIERING
        } else {
            0
        }) | (if p.data_block_shift > p.block_shift {
            tess_format::desc::features::INCOMPAT_LARGE_BLOCK
        } else {
            0
        }) | (if p.data_csum {
            tess_format::desc::features::INCOMPAT_DATA_CSUM
        } else {
            0
        }),
        created_at_ns: p.now_ns,
        hash_salt: p.hash_salt,
        inode_size: p.inode_size,
        max_repl_data: p.max_repl_data,
        max_repl_meta: p.max_repl_meta,
        def_repl_data: p.repl_data,
        def_repl_meta: p.repl_meta,
        n_pools: p.pools.len() as u16,
        sys_block_shift: p.block_shift,
        sys_sub_shift: p.sub_shift,
        n_disks: disks.len() as u32,
        n_regions_meta: p.n_regions,
        n_ino_regions: p.n_ino_regions,
        inode_file_root: geo.ifile_root,
        root_fileset_ino: sysino::ROOT,
        journal_table: t.jnltab,
        disk_table: t.disktab,
        pool_table: t.pooltab,
        fileset_table: BlockPtr::NULL,
        snapshot_table: BlockPtr::NULL,
        quota_files: [0; 3],
        policy_ino: 0,
        log_slots: p.log_slots,
        mount_gen: 0,
        state: FsState::Clean,
        desc_disks: {
            let mut a = [0u32; tess_format::desc::MAX_DESC_DISKS];
            let set = super::geo::pick_desc_set(geo, &Default::default(), &[]);
            for (s, d) in a.iter_mut().zip(&set) {
                *s = *d;
            }
            a
        },
        log_copies: geo.log_copies,
        data_block_shift: if p.data_block_shift > p.block_shift {
            p.data_block_shift
        } else {
            0
        },
    };
    let mut dblock = vec![0u8; DESC_BLOCK_SIZE];
    desc.encode_block(&mut dblock)?;

    Ok(dblock)
}

fn pool_flags_of(id: u16, default_pool: u16, fast_tier_pool: Option<u16>) -> u16 {
    let mut f = if id == 0 {
        pool_flags::SYSTEM | pool_flags::DATA
    } else {
        pool_flags::DATA
    };
    if id == default_pool {
        f |= pool_flags::DEFAULT_PLACEMENT;
    }
    if fast_tier_pool == Some(id) {
        f |= pool_flags::FAST_TIER;
    }
    f
}

/// A fileset name as stored (64 bytes, zero padded).
pub(crate) fn fset_name(n: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for (d, s) in out.iter_mut().zip(n) {
        *d = *s;
    }
    out
}

pub(crate) fn pool_name(n: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (d, s) in out.iter_mut().zip(n) {
        *d = *s;
    }
    out
}

/// Rewrite every label with the file system id and disk index, last.
#[inline(never)]
fn labels(disks: &[MkfsDisk], fs_id: [u8; 16], out: &mut Vec<IoReq>) -> Result<(), FsError> {
    for (i, d) in disks.iter().enumerate() {
        let index = i as u32 + 1;
        out.push(IoReq::Flush { disk: index });
        for (m, label) in core::iter::once(&d.label).enumerate() {
            let mut l = *label;
            l.fs_id = fs_id;
            l.disk_index = index;
            l.label_gen += 1;
            let bytes = l.encode_label()?;
            for off in label_offsets(l.size_bytes)? {
                out.push(IoReq::Write {
                    loc: Loc::new(super::member_disk(index, m as u32), off),
                    data: bytes.to_vec(),
                    alt: Alts::NONE,
                });
            }
        }
        out.push(IoReq::Flush { disk: index });
    }
    Ok(())
}

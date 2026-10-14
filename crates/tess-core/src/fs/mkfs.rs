//! `mkfs`: lay out a new file system over a set of labelled NSDs (§19.2).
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
use super::cache::Loc;
use super::geo::{Disk, Geometry, MAX_LOG_SLOTS, sysino};
use super::ops::DESC_SLOT_B;
use super::{FsError, IoReq, full_ptr};

/// Size of the descriptor area at the start of every data area.
pub const DESC_AREA: u64 = 1 << 20;

#[derive(Debug, Clone)]
pub struct MkfsParams {
    pub fs_id: [u8; 16],
    pub name: [u8; 64],
    pub hash_salt: [u8; 16],
    pub block_shift: u8,
    pub sub_shift: u8,
    pub inode_size: u32,
    pub n_regions: u32,
    pub n_ino_regions: u32,
    pub log_slots: u32,
    pub journal_bytes: u64,
    pub now_ns: u64,
    /// Mirror copies per logical disk (recorded in the descriptor).
    pub repl_meta: u8,
    pub repl_data: u8,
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
            sub_shift: 5,
            inode_size: 1024,
            n_regions: 64,
            n_ino_regions: 16,
            log_slots,
            journal_bytes: 16 << 20,
            now_ns,
            repl_meta: 1,
            repl_data: 1,
        }
    }
}

/// One logical disk to format, with the current label of its first NSD.
#[derive(Debug, Clone)]
pub struct MkfsDisk {
    pub label: NsdLabel,
    /// Failure group.
    pub fg: u32,
    /// Labels of the other NSDs of its mirror group (§10.6). The logical
    /// disk is as large as the smallest one.
    pub mirrors: Vec<NsdLabel>,
}

impl MkfsDisk {
    pub fn new(label: NsdLabel, fg: u32) -> Self {
        Self {
            label,
            fg,
            mirrors: Vec::new(),
        }
    }

    fn data_end(&self) -> u64 {
        self.mirrors
            .iter()
            .map(|l| l.data_end)
            .fold(self.label.data_end, u64::min)
    }
}

struct Builder {
    geo: Geometry,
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

    /// A sealed metadata block.
    #[inline(never)]
    fn meta(
        &mut self,
        a: DiskAddr,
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
        let loc = self.loc(a)?;
        self.units.insert(loc, b);
        Ok(())
    }

    /// Register a system inode whose data blocks are `blocks` (in logical
    /// order; holes as `None`), building indirect blocks as needed.
    #[inline(never)]
    fn file(
        &mut self,
        ino: u64,
        mut d: DiskInode,
        blocks: &[Option<DiskAddr>],
    ) -> Result<(), FsError> {
        let bs = self.geo.block_size();
        let isz = self.geo.inode_size;
        let tail = tail_ptr_count(isz, 0);
        let per = ptrs_per_ind(bs);
        let s = u64::from(self.geo.subs_per_block());
        let ptr = |a: &Option<DiskAddr>, g: &Geometry| a.map_or(BlockPtr::NULL, |a| full_ptr(g, a));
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
                let a = self.alloc(1, 1)?;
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
                *tails.get_mut(i).ok_or(FsError::TooBig)? = full_ptr(&self.geo, a);
            }
        } else {
            return Err(FsError::TooBig);
        }
        d.size = d.size.max(blocks.len() as u64 * bs as u64);
        self.inodes.insert(ino, (d, tails));
        Ok(())
    }
}

fn sys_inode(mode_: u32, now: Ts) -> DiskInode {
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
    // Mirrors share the data layout of their logical disk.
    if disks.iter().any(|d| {
        d.mirrors.len() + 1 > tess_format::MAX_REPL
            || d.mirrors.iter().any(|m| m.data_start != d.label.data_start)
    }) {
        return Err(FsError::Inval);
    }
    let repl = disks.iter().map(|d| d.mirrors.len() + 1).min().unwrap_or(1) as u8;
    if p.repl_meta > repl || p.repl_data > repl || p.repl_meta == 0 || p.repl_data == 0 {
        return Err(FsError::Inval);
    }
    let bs = 1u64 << p.block_shift;
    let sub_size = bs >> p.sub_shift;
    if p.block_shift != 16 || !(5..=10).contains(&p.sub_shift) {
        return Err(FsError::Inval);
    }
    if !sub_size.is_multiple_of(u64::from(p.inode_size)) {
        // Inode records are cached and journaled per subblock, so a record
        // must never straddle two subblocks.
        return Err(FsError::Inval);
    }
    let fs_id_lo = tess_format::desc::fs_id_lo(&p.fs_id);
    let geo = Geometry {
        fs_id: p.fs_id,
        fs_id_lo,
        block_shift: p.block_shift,
        sub_shift: p.sub_shift,
        inode_size: p.inode_size as usize,
        n_regions: p.n_regions,
        n_ino_regions: p.n_ino_regions,
        log_slots: p.log_slots,
        hash_salt: p.hash_salt,
        ifile_root: DiskAddr::NULL,
        disks: disks
            .iter()
            .enumerate()
            .map(|(i, d)| Disk {
                index: i as u32 + 1,
                data_start: d.label.data_start,
                n_blocks: (d.data_end() - d.label.data_start) / bs,
                fg: d.fg,
            })
            .collect(),
        repl_meta: p.repl_meta,
        repl_data: p.repl_data,
    };
    let n = disks.len() as u32;
    let reserve = DESC_AREA.div_ceil(bs);
    let mut b = Builder {
        next: vec![reserve; disks.len()],
        used: disks.iter().map(|_| vec![(0, reserve)]).collect(),
        geo,
        units: BTreeMap::new(),
        inodes: BTreeMap::new(),
    };
    let now = Ts {
        sec: (p.now_ns / 1_000_000_000) as i64,
        nsec: (p.now_ns % 1_000_000_000) as u32,
    };
    let reg = mode::S_IFREG;

    // Inode file blocks for every system inode.
    let ipb = b.geo.inodes_per_block();
    let mut sys: Vec<u64> = vec![
        sysino::INODE_FILE,
        sysino::ROOT,
        sysino::DISKTAB,
        sysino::POOLTAB,
        sysino::JNLTAB,
        sysino::QUOTA_USER,
        sysino::QUOTA_GROUP,
        sysino::INO_ALLOC,
        sysino::ALLOC_MAP,
    ];
    sys.extend((0..u64::from(p.log_slots)).map(|s| sysino::JOURNAL_BASE + s));
    let ifile_len = sys.iter().map(|i| i / ipb).max().unwrap_or(0) + 1;
    let mut ifile: Vec<Option<DiskAddr>> = vec![None; ifile_len as usize];
    for i in &sys {
        let slot = ifile.get_mut((i / ipb) as usize).ok_or(FsError::Corrupt)?;
        if slot.is_none() {
            *slot = Some(b.alloc(1, 1)?);
        }
    }
    b.geo.ifile_root = ifile.first().copied().flatten().ok_or(FsError::Corrupt)?;

    let disktab = b.alloc(1, 1)?;
    let pooltab = b.alloc(1, 1)?;
    let jnltab = b.alloc(1, 1)?;
    let root = b.alloc(1, 1)?;
    let mut inomap = Vec::new();
    for _ in 0..p.n_ino_regions {
        inomap.push(Some(b.alloc(1, 1)?));
    }
    // Block alloc map: one slot per (region, disk, segment).
    let segs = b.geo.segs_per_region();
    let cap = b.geo.seg_capacity();
    let mut amap: Vec<Option<DiskAddr>> = Vec::new();
    let mut seg_info = Vec::new();
    for r in 0..p.n_regions {
        for d in b.geo.disks.clone() {
            let (first, end) = b.geo.region_blocks(&d, r);
            for k in 0..segs {
                let sf = first + k * cap;
                if sf < end {
                    amap.push(Some(b.alloc(1, 1)?));
                    seg_info.push(SegmentInfo {
                        region: r,
                        disk: d.index,
                        first_block: sf,
                        n_blocks: (end - sf).min(cap) as u32,
                        sub_shift: p.sub_shift,
                    });
                } else {
                    amap.push(None);
                }
            }
        }
    }
    // Journals.
    let jblocks = p.journal_bytes / bs;
    if jblocks == 0 {
        return Err(FsError::Inval);
    }
    let mut journals = Vec::new();
    for s in 0..p.log_slots {
        let disk = s % n + 1;
        let a = b.alloc(disk, jblocks)?;
        let blocks: Vec<Option<DiskAddr>> = (0..jblocks)
            .map(|i| Some(DiskAddr::new(disk, a.sub + (i << p.sub_shift))))
            .collect();
        journals.push(blocks);
    }

    // System inodes (indirect blocks are allocated here, before the alloc
    // map bitmaps are filled).
    b.file(sysino::INODE_FILE, sys_inode(reg, now), &ifile)?;
    let mut rd = sys_inode(mode::S_IFDIR | 0o755, now);
    rd.nlink = 2;
    rd.parent_hint = sysino::ROOT;
    rd.flags = iflags::DIR_HASHED;
    b.file(sysino::ROOT, rd, &[Some(root)])?;
    b.file(sysino::DISKTAB, sys_inode(reg, now), &[Some(disktab)])?;
    b.file(sysino::POOLTAB, sys_inode(reg, now), &[Some(pooltab)])?;
    b.file(sysino::JNLTAB, sys_inode(reg, now), &[Some(jnltab)])?;
    // Quota files start empty (sparse, §17).
    b.file(sysino::QUOTA_USER, sys_inode(reg, now), &[])?;
    b.file(sysino::QUOTA_GROUP, sys_inode(reg, now), &[])?;
    b.file(sysino::INO_ALLOC, sys_inode(reg, now), &inomap)?;
    b.file(sysino::ALLOC_MAP, sys_inode(reg, now), &amap)?;
    for (s, blocks) in journals.iter().enumerate() {
        b.file(sysino::JOURNAL_BASE + s as u64, sys_inode(reg, now), blocks)?;
    }

    // Metadata blocks.
    let entries: Vec<DiskEntry> = disks
        .iter()
        .zip(b.geo.disks.clone())
        .map(|(d, g)| DiskEntry {
            nsd_id: d.label.nsd_id,
            pool: 0,
            usage: DiskUsage::DataAndMetadata,
            avail: DiskAvail::Up,
            status: DiskStatus::Ready,
            fg: [d.fg, 0, 0],
            size_sub: g.n_blocks << p.sub_shift,
            mul_ino: 0,
            added_gen: 1,
        })
        .collect();
    b.meta(disktab, BlockType::DiskTab, sysino::DISKTAB, 0, 0, |pl| {
        Ok(encode_table(pl, entries.iter())?)
    })?;
    let mut pname = [0u8; 32];
    if let Some(d) = pname.get_mut(..6) {
        d.copy_from_slice(b"system");
    }
    let pool = PoolEntry {
        id: 0,
        flags: pool_flags::SYSTEM | pool_flags::DATA | pool_flags::DEFAULT_PLACEMENT,
        block_shift: p.block_shift,
        sub_shift: p.sub_shift,
        stripe_method: 0,
        alloc_map_ino: sysino::ALLOC_MAP,
        n_regions: p.n_regions,
        name: pname,
        created_ns: p.now_ns,
    };
    b.meta(pooltab, BlockType::PoolTab, sysino::POOLTAB, 0, 0, |pl| {
        Ok(encode_table(pl, [pool].iter())?)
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
    b.meta(root, BlockType::Dir, sysino::ROOT, 0, 0, |pl| {
        DirBlock::init(pl)?;
        Ok(())
    })?;
    for (r, a) in inomap.iter().enumerate() {
        let a = a.ok_or(FsError::Corrupt)?;
        let r = r as u32;
        let first = u64::from(r) * u64::from(INOS_PER_REGION);
        let sys_ = sys.clone();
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
    // Alloc map segments, now that every allocation is known.
    let used = b.used.clone();
    let mut si = seg_info.iter();
    for (logical, a) in amap.iter().enumerate() {
        let Some(a) = a else { continue };
        let info = *si.next().ok_or(FsError::Corrupt)?;
        let ranges = used
            .get((info.disk - 1) as usize)
            .cloned()
            .unwrap_or_default();
        let s = b.geo.subs_per_block();
        b.meta(
            *a,
            BlockType::Alloc,
            sysino::ALLOC_MAP,
            logical as u64,
            0,
            |pl| {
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
            },
        )?;
    }
    // Inode file blocks with every system inode record.
    let isz = b.geo.inode_size;
    let inodes = core::mem::take(&mut b.inodes);
    for (lb, a) in ifile.iter().enumerate() {
        let Some(a) = a else { continue };
        let mut blk = vec![0u8; b.geo.block_size()];
        for (ino, (d, tails)) in inodes.range(lb as u64 * ipb..(lb as u64 + 1) * ipb) {
            let off = ((ino % ipb) as usize) * isz;
            let rec = blk.get_mut(off..off + isz).ok_or(FsError::Corrupt)?;
            for (i, t) in tails.iter().enumerate() {
                inode::set_tail_ptr(rec, 0, i, t)?;
            }
            inode::write_record(rec, *ino, d)?;
        }
        let loc = b.loc(*a)?;
        b.units.insert(loc, blk);
    }

    let tables = Tables {
        jnltab,
        disktab,
        pooltab,
    };
    let dblock = descriptor(p, disks, &b.geo, &tables)?;

    let mut out = Vec::new();
    for blocks in &journals {
        for a in blocks.iter().flatten() {
            out.push(IoReq::Zero {
                loc: b.loc(*a)?,
                len: bs,
            });
        }
    }
    for (loc, data) in core::mem::take(&mut b.units) {
        out.push(IoReq::Write { loc, data });
    }
    for d in b.geo.disks.iter().take(Geometry::desc_set(disks.len())) {
        out.push(IoReq::Write {
            loc: Loc::new(d.index, d.data_start),
            data: dblock.clone(),
        });
        out.push(IoReq::Zero {
            loc: Loc::new(d.index, d.data_start + DESC_SLOT_B),
            len: DESC_BLOCK_SIZE as u64,
        });
    }
    labels(disks, p.fs_id, &mut out)?;
    Ok(out)
}

/// Locations of the system tables named by the descriptor.
struct Tables {
    jnltab: DiskAddr,
    disktab: DiskAddr,
    pooltab: DiskAddr,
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
        incompat: 0,
        created_at_ns: p.now_ns,
        hash_salt: p.hash_salt,
        inode_size: p.inode_size,
        max_repl_data: p.repl_data,
        max_repl_meta: p.repl_meta,
        def_repl_data: p.repl_data,
        def_repl_meta: p.repl_meta,
        n_pools: 1,
        sys_block_shift: p.block_shift,
        sys_sub_shift: p.sub_shift,
        n_disks: disks.len() as u32,
        n_regions_meta: p.n_regions,
        n_ino_regions: p.n_ino_regions,
        inode_file_root: full_ptr(geo, geo.ifile_root),
        root_fileset_ino: sysino::ROOT,
        journal_table: full_ptr(geo, t.jnltab),
        disk_table: full_ptr(geo, t.disktab),
        pool_table: full_ptr(geo, t.pooltab),
        fileset_table: BlockPtr::NULL,
        snapshot_table: BlockPtr::NULL,
        quota_files: [0; 3],
        policy_ino: 0,
        log_slots: p.log_slots,
        mount_gen: 0,
        state: FsState::Clean,
    };
    let mut dblock = vec![0u8; DESC_BLOCK_SIZE];
    desc.encode_block(&mut dblock)?;

    Ok(dblock)
}

/// Rewrite every label with the file system id and disk index, last.
/// Each member of a mirror group keeps its own label.
#[inline(never)]
fn labels(disks: &[MkfsDisk], fs_id: [u8; 16], out: &mut Vec<IoReq>) -> Result<(), FsError> {
    for (i, d) in disks.iter().enumerate() {
        let index = i as u32 + 1;
        out.push(IoReq::Flush { disk: index });
        for (m, label) in core::iter::once(&d.label).chain(&d.mirrors).enumerate() {
            let mut l = *label;
            l.fs_id = fs_id;
            l.disk_index = index;
            l.label_gen += 1;
            let bytes = l.encode_label()?;
            for off in label_offsets(l.size_bytes)? {
                out.push(IoReq::Write {
                    loc: Loc::new(super::member_disk(index, m as u32), off),
                    data: bytes.to_vec(),
                });
            }
        }
        out.push(IoReq::Flush { disk: index });
    }
    Ok(())
}

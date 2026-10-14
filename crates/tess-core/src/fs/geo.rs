//! File system geometry: block and subblock sizes, disks, regions and the
//! placement of system files (§7.4, §7.6, §7.7).

use alloc::vec::Vec;

use tess_format::addr::DiskAddr;
use tess_format::inomap::INOS_PER_REGION;

use super::FsError;

/// System inode numbers (§7.4).
pub mod sysino {
    pub const INODE_FILE: u64 = 1;
    pub const ROOT: u64 = 2;
    pub const DISKTAB: u64 = 3;
    pub const POOLTAB: u64 = 4;
    pub const JNLTAB: u64 = 6;
    /// User and group quota files (§17).
    pub const QUOTA_USER: u64 = 8;
    pub const QUOTA_GROUP: u64 = 9;
    pub const INO_ALLOC: u64 = 13;
    /// Journal of log slot `s` is inode `JOURNAL_BASE + s`.
    pub const JOURNAL_BASE: u64 = 32;
    /// Alloc map file of pool 0 (`64 + pool id`).
    pub const ALLOC_MAP: u64 = 64;
    /// First inode number handed out to users.
    pub const FIRST_USER: u64 = 65;
}

/// Maximum log slots: journals live in the reserved inode range 32..64.
pub const MAX_LOG_SLOTS: u32 = (sysino::ALLOC_MAP - sysino::JOURNAL_BASE) as u32;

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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Geometry {
    pub fs_id: [u8; 16],
    pub fs_id_lo: u64,
    pub block_shift: u8,
    pub sub_shift: u8,
    pub inode_size: usize,
    pub n_regions: u32,
    pub n_ino_regions: u32,
    pub log_slots: u32,
    pub hash_salt: [u8; 16],
    /// Block 0 of the inode file (descriptor `inode_file_root`); holds
    /// inodes `0..inodes_per_block`, including inode 1 whose tail maps the
    /// rest of the inode file.
    pub ifile_root: DiskAddr,
    /// Sorted by index, indices `1..=n`.
    pub disks: Vec<Disk>,
    /// Replicas of metadata blocks and default replicas of file data
    /// (§10.6).
    pub repl_meta: u8,
    pub repl_data: u8,
}

impl Geometry {
    pub fn block_size(&self) -> usize {
        1 << self.block_shift
    }

    pub fn subs_per_block(&self) -> u32 {
        1 << self.sub_shift
    }

    pub fn sub_size(&self) -> u64 {
        1 << (self.block_shift - self.sub_shift)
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

    /// Physical block number of a block-aligned address.
    pub fn addr_block(&self, a: DiskAddr) -> Result<u64, FsError> {
        if a.sub & (u64::from(self.subs_per_block()) - 1) != 0 {
            return Err(FsError::Corrupt);
        }
        Ok(a.sub >> self.sub_shift)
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

    /// Segments per (region, disk); the same for every disk, sized for the
    /// largest one.
    pub fn segs_per_region(&self) -> u64 {
        let most = self
            .disks
            .iter()
            .map(|d| d.n_blocks.div_ceil(u64::from(self.n_regions)) + 1)
            .max()
            .unwrap_or(1);
        most.div_ceil(self.seg_capacity()).max(1)
    }

    /// Position of disk `index` in `disks`.
    fn disk_pos(&self, index: u32) -> Result<u64, FsError> {
        self.disks
            .iter()
            .position(|d| d.index == index)
            .map(|p| p as u64)
            .ok_or(FsError::Corrupt)
    }

    /// Logical block of the alloc map file holding segment `k` of
    /// `(region, disk)`.
    pub fn seg_logical(&self, region: u32, disk: u32, k: u64) -> Result<u64, FsError> {
        let per_region = self.disks.len() as u64 * self.segs_per_region();
        Ok(u64::from(region) * per_region + self.disk_pos(disk)? * self.segs_per_region() + k)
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

    /// Descriptor set (§7.2): the first 1, 3 or 5 disks. The full design has
    /// the FSM pick them across failure groups and record the choice; until
    /// then the set is a pure function of the disk count, so every node
    /// agrees on it without extra state.
    pub fn desc_set(n_disks: usize) -> usize {
        match n_disks {
            0 => 0,
            1 | 2 => 1,
            3 | 4 => 3,
            _ => 5,
        }
    }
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
            sub_shift: 5,
            inode_size: 4096,
            n_regions: 64,
            n_ino_regions: 16,
            log_slots: 8,
            hash_salt: [2; 16],
            ifile_root: DiskAddr::new(1, 512),
            disks: blocks
                .iter()
                .enumerate()
                .map(|(i, b)| Disk {
                    index: i as u32 + 1,
                    data_start: 1 << 20,
                    n_blocks: *b,
                    fg: i as u32 + 1,
                })
                .collect(),
            repl_meta: 1,
            repl_data: 1,
        }
    }

    #[test]
    fn regions_partition_every_disk() {
        let g = geo(&[327_664, 655_344, 1000]);
        for d in &g.disks {
            let mut next = 0;
            for r in 0..g.n_regions {
                let (f, e) = g.region_blocks(d, r);
                assert_eq!(f, next);
                assert!(e - f <= g.segs_per_region() * g.seg_capacity());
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

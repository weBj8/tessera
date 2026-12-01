//! Inodes (§7.5).
//!
//! Inode records are fixed-size (`inode_size`) slots in the inode file; an
//! inode-file block is a plain array of records with no block header, so each
//! record carries its own 24-byte header with magic, LSN, CRC and the low 32
//! bits of its inode number (owner check).
//!
//! ```text
//! [0, 256)            fixed part (DiskInode)
//! [256, inode_size)   tail: block pointers | inline data, then inline xattrs
//!                     packed at the end of the tail (xattr_len bytes)
//! ```

use crate::FormatError;
use crate::addr::BlockPtr;
use crate::block::Lsn;
use crate::codec::{Fixed, Reader, Writer};
use crate::crc::crc32c_skip;

pub const INODE_MAGIC: u32 = u32::from_le_bytes(*b"TEIN");
pub const INODE_VERSION: u8 = 1;
pub const INODE_FIXED_SIZE: usize = 256;
const CRC_OFFSET: usize = 16;

/// Inode flags (§7.5).
pub mod iflags {
    pub const INLINE_DATA: u32 = 1 << 0;
    pub const INLINE_XATTR: u32 = 1 << 1;
    pub const IMMUTABLE: u32 = 1 << 2;
    pub const APPEND: u32 = 1 << 3;
    pub const NODUMP: u32 = 1 << 4;
    pub const ILL_REPLICATED: u32 = 1 << 5;
    pub const ILL_PLACED: u32 = 1 << 6;
    pub const CORRUPT: u32 = 1 << 7;
    pub const ORPHAN: u32 = 1 << 8;
    pub const DATA_CSUM: u32 = 1 << 9;
    pub const DATA_SHIP_DEFAULT: u32 = 1 << 10;
    pub const DIR_HASHED: u32 = 1 << 11;
    /// Root directory of a fileset other than the root fileset (§16.2).
    pub const FSET_ROOT: u32 = 1 << 12;
    /// Access times are not updated (`chattr +A`).
    pub const NOATIME: u32 = 1 << 13;
    /// Changes are written synchronously (`chattr +S`).
    pub const SYNC: u32 = 1 << 14;
    pub const ALL: u32 = (1 << 15) - 1;
    /// The flags users set with `chattr` (`FS_IOC_SETFLAGS`).
    pub const USER: u32 = IMMUTABLE | APPEND | NODUMP | NOATIME | SYNC;
}

/// Maximum indirection levels.
pub const MAX_LEVELS: u8 = 4;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Ts {
    pub sec: i64,
    pub nsec: u32,
}

impl Fixed for Ts {
    const SIZE: usize = 16;
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.i64(self.sec)?;
        w.u32(self.nsec)?;
        w.zeros(4)
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let sec = r.i64()?;
        let nsec = r.u32()?;
        r.zeros(4)?;
        if nsec >= 1_000_000_000 {
            return Err(FormatError::OutOfRange);
        }
        Ok(Self { sec, nsec })
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Ts {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Self {
            sec: i64::arbitrary(u)?,
            nsec: u.int_in_range(0..=999_999_999)?,
        })
    }
}

/// Fixed 256-byte part of an inode record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DiskInode {
    pub lsn: Lsn,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub nsub: u64,
    pub atime: Ts,
    pub mtime: Ts,
    pub ctime: Ts,
    pub btime: Ts,
    pub generation: u32,
    pub flags: u32,
    pub pool: u16,
    pub repl_data: u8,
    pub repl_meta: u8,
    /// 0 = pointers in inode, 1..=4 indirect levels.
    pub levels: u8,
    pub fileset: u32,
    /// Blocks `0..fast_tier_blocks` allocate in the fast-tier pool (§6.3, §17.2).
    pub fast_tier_blocks: u32,
    /// Access temperature in 16.16 fixed point (§17.4).
    pub heat: u32,
    /// Tracking period index when `heat` was last updated (§17.4).
    pub heat_period: u32,
    pub parent_hint: u64,
    pub snap_link: u64,
    pub xattr_blk: BlockPtr,
    /// A collapse or insert range in progress (§10.5): its state, so
    /// that a crash leaves it finishable.
    pub shift: Shift,
    pub rdev: u64,
    pub change_count: u64,
    /// Directory: max bucket depth D (§7.8). 0 for non-directories.
    pub dir_max_depth: u8,
    /// Bytes of inline xattrs at the end of the tail.
    pub xattr_len: u16,
}

/// State of a collapse or insert range on a file (§10.5). Each step
/// changes it in the transaction that moves the blocks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Shift {
    /// [`shift_op`]: none, collapse (freeing, then moving), insert.
    pub op: u8,
    /// First logical block of the range.
    pub first: u64,
    /// Blocks in the range.
    pub n: u64,
    /// Progress: collapse moves blocks from here up; insert moves blocks
    /// below here.
    pub bound: u64,
}

pub mod shift_op {
    pub const NONE: u8 = 0;
    /// Collapse: freeing the blocks of the range.
    pub const COLLAPSE_FREE: u8 = 1;
    /// Collapse: moving the blocks past it down.
    pub const COLLAPSE_MOVE: u8 = 2;
    /// Insert: moving the blocks from `first` up.
    pub const INSERT: u8 = 3;
}

/// `S_IFMT` and file type bits (same values as Linux).
pub mod mode {
    pub const S_IFMT: u32 = 0o170000;
    pub const S_IFSOCK: u32 = 0o140000;
    pub const S_IFLNK: u32 = 0o120000;
    pub const S_IFREG: u32 = 0o100000;
    pub const S_IFBLK: u32 = 0o060000;
    pub const S_IFDIR: u32 = 0o040000;
    pub const S_IFCHR: u32 = 0o020000;
    pub const S_IFIFO: u32 = 0o010000;
}

impl DiskInode {
    pub fn is_dir(&self) -> bool {
        self.mode & mode::S_IFMT == mode::S_IFDIR
    }

    /// An all-zero record (never allocated or freed).
    pub fn is_free(&self) -> bool {
        self.mode == 0
    }

    fn validate(&self, inode_size: usize) -> Result<(), FormatError> {
        if self.flags & !iflags::ALL != 0 {
            return Err(FormatError::NonZeroReserved);
        }
        if self.levels > MAX_LEVELS {
            return Err(FormatError::OutOfRange);
        }
        let tail = inode_size
            .checked_sub(INODE_FIXED_SIZE)
            .ok_or(FormatError::OutOfRange)?;
        if usize::from(self.xattr_len) > tail {
            return Err(FormatError::OutOfRange);
        }
        if self.flags & iflags::INLINE_DATA != 0
            && (self.levels != 0 || self.size > (tail - usize::from(self.xattr_len)) as u64)
        {
            return Err(FormatError::Inconsistent);
        }
        if !matches!(
            self.mode & mode::S_IFMT,
            0 | mode::S_IFSOCK
                | mode::S_IFLNK
                | mode::S_IFREG
                | mode::S_IFBLK
                | mode::S_IFDIR
                | mode::S_IFCHR
                | mode::S_IFIFO
        ) {
            return Err(FormatError::BadEnum);
        }
        Ok(())
    }

    fn encode_fixed(&self, ino: u64, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.u32(INODE_MAGIC)?;
        w.u8(INODE_VERSION)?;
        w.zeros(3)?;
        w.u64(self.lsn.0)?;
        w.u32(0)?; // crc, filled by seal
        w.u32(ino as u32)?;
        w.u32(self.mode)?;
        w.u32(self.nlink)?;
        w.u32(self.uid)?;
        w.u32(self.gid)?;
        w.u64(self.size)?;
        w.u64(self.nsub)?;
        w.i64(self.atime.sec)?;
        w.u32(self.atime.nsec)?;
        w.u32(self.heat)?;
        w.i64(self.mtime.sec)?;
        w.u32(self.mtime.nsec)?;
        w.u32(self.heat_period)?;
        w.put(&self.ctime)?;
        w.put(&self.btime)?;
        w.u32(self.generation)?;
        w.u32(self.flags)?;
        w.u16(self.pool)?;
        w.u8(self.repl_data)?;
        w.u8(self.repl_meta)?;
        w.u8(self.levels)?;
        w.zeros(3)?;
        w.u32(self.fileset)?;
        w.u32(self.fast_tier_blocks)?;
        w.u64(self.parent_hint)?;
        w.u64(self.snap_link)?;
        w.put(&self.xattr_blk)?;
        w.u64(self.shift.first)?;
        w.u64(self.rdev)?;
        w.u64(self.change_count)?;
        w.u8(self.dir_max_depth)?;
        w.zeros(1)?;
        w.u16(self.xattr_len)?;
        w.u8(self.shift.op)?;
        w.zeros(3)?;
        w.u64(self.shift.n)?;
        w.u64(self.shift.bound)
    }

    fn decode_fixed(r: &mut Reader<'_>) -> Result<(Self, u32), FormatError> {
        if r.u32()? != INODE_MAGIC {
            return Err(FormatError::BadMagic);
        }
        if r.u8()? != INODE_VERSION {
            return Err(FormatError::BadVersion);
        }
        r.zeros(3)?;
        let lsn = Lsn(r.u64()?);
        let _crc = r.u32()?;
        let ino_lo = r.u32()?;
        let mut d = Self {
            lsn,
            ..Self::default()
        };
        d.mode = r.u32()?;
        d.nlink = r.u32()?;
        d.uid = r.u32()?;
        d.gid = r.u32()?;
        d.size = r.u64()?;
        d.nsub = r.u64()?;
        let atime_sec = r.i64()?;
        let atime_nsec = r.u32()?;
        if atime_nsec >= 1_000_000_000 {
            return Err(FormatError::OutOfRange);
        }
        d.atime = Ts {
            sec: atime_sec,
            nsec: atime_nsec,
        };
        d.heat = r.u32()?;
        let mtime_sec = r.i64()?;
        let mtime_nsec = r.u32()?;
        if mtime_nsec >= 1_000_000_000 {
            return Err(FormatError::OutOfRange);
        }
        d.mtime = Ts {
            sec: mtime_sec,
            nsec: mtime_nsec,
        };
        d.heat_period = r.u32()?;
        d.ctime = r.get()?;
        d.btime = r.get()?;
        d.generation = r.u32()?;
        d.flags = r.u32()?;
        d.pool = r.u16()?;
        d.repl_data = r.u8()?;
        d.repl_meta = r.u8()?;
        d.levels = r.u8()?;
        r.zeros(3)?;
        d.fileset = r.u32()?;
        d.fast_tier_blocks = r.u32()?;
        d.parent_hint = r.u64()?;
        d.snap_link = r.u64()?;
        d.xattr_blk = r.get()?;
        d.shift.first = r.u64()?;
        d.rdev = r.u64()?;
        d.change_count = r.u64()?;
        d.dir_max_depth = r.u8()?;
        r.zeros(1)?;
        d.xattr_len = r.u16()?;
        d.shift.op = r.u8()?;
        r.zeros(3)?;
        d.shift.n = r.u64()?;
        d.shift.bound = r.u64()?;
        if d.shift.op > shift_op::INSERT {
            return Err(FormatError::BadEnum);
        }
        Ok((d, ino_lo))
    }
}

/// Check that `inode_size` is a supported record size.
pub fn check_inode_size(inode_size: usize) -> Result<(), FormatError> {
    if matches!(inode_size, 512 | 1024 | 2048 | 4096) {
        Ok(())
    } else {
        Err(FormatError::OutOfRange)
    }
}

/// Number of direct `BlockPtr`s that fit in the tail.
pub fn tail_ptr_count(inode_size: usize, xattr_len: u16) -> usize {
    inode_size.saturating_sub(INODE_FIXED_SIZE + usize::from(xattr_len)) / BlockPtr::SIZE
}

/// A record slot is all zeros: never-used inode.
pub fn record_is_empty(rec: &[u8]) -> bool {
    rec.iter().all(|b| *b == 0)
}

/// Encode `inode` (fixed part) into `rec` (one `inode_size` slot), keeping the
/// tail bytes as they are, and seal it with a CRC over the whole record.
pub fn write_record(rec: &mut [u8], ino: u64, inode: &DiskInode) -> Result<(), FormatError> {
    check_inode_size(rec.len())?;
    inode.validate(rec.len())?;
    {
        let fixed = rec
            .get_mut(..INODE_FIXED_SIZE)
            .ok_or(FormatError::Truncated)?;
        let mut w = Writer::new(fixed);
        inode.encode_fixed(ino, &mut w)?;
    }
    reseal_record(rec)
}

/// Recompute the CRC after modifying the tail in place.
pub fn reseal_record(rec: &mut [u8]) -> Result<(), FormatError> {
    let crc = crc32c_skip(rec, CRC_OFFSET);
    crate::codec::put_u32(rec, CRC_OFFSET, crc)
}

/// Decode and verify one inode record. Returns `None` for an all-zero slot.
pub fn read_record(rec: &[u8], ino: u64) -> Result<Option<DiskInode>, FormatError> {
    check_inode_size(rec.len())?;
    if record_is_empty(rec) {
        return Ok(None);
    }
    let stored = crate::codec::get_u32(rec, CRC_OFFSET)?;
    let mut r = Reader::new(rec);
    let (d, ino_lo) = DiskInode::decode_fixed(&mut r)?;
    if crc32c_skip(rec, CRC_OFFSET) != stored {
        return Err(FormatError::BadCrc);
    }
    if ino_lo != ino as u32 {
        return Err(FormatError::WrongOwner);
    }
    d.validate(rec.len())?;
    Ok(Some(d))
}

/// Tail of a record: bytes after the fixed part.
pub fn tail(rec: &[u8]) -> Result<&[u8], FormatError> {
    rec.get(INODE_FIXED_SIZE..).ok_or(FormatError::Truncated)
}

pub fn tail_mut(rec: &mut [u8]) -> Result<&mut [u8], FormatError> {
    rec.get_mut(INODE_FIXED_SIZE..)
        .ok_or(FormatError::Truncated)
}

/// Read direct/top-level pointer `i` from the tail.
pub fn tail_ptr(rec: &[u8], xattr_len: u16, i: usize) -> Result<BlockPtr, FormatError> {
    if i >= tail_ptr_count(rec.len(), xattr_len) {
        return Err(FormatError::OutOfRange);
    }
    let off = i * BlockPtr::SIZE;
    BlockPtr::from_bytes(
        tail(rec)?
            .get(off..off + BlockPtr::SIZE)
            .ok_or(FormatError::Truncated)?,
    )
}

/// Write pointer `i` into the tail. Caller must reseal.
pub fn set_tail_ptr(
    rec: &mut [u8],
    xattr_len: u16,
    i: usize,
    p: &BlockPtr,
) -> Result<(), FormatError> {
    if i >= tail_ptr_count(rec.len(), xattr_len) {
        return Err(FormatError::OutOfRange);
    }
    let off = i * BlockPtr::SIZE;
    p.to_bytes(
        tail_mut(rec)?
            .get_mut(off..off + BlockPtr::SIZE)
            .ok_or(FormatError::Truncated)?,
    )
}

/// Inline data area (for `INLINE_DATA` inodes and inline symlinks).
pub fn inline_data<'a>(rec: &'a [u8], inode: &DiskInode) -> Result<&'a [u8], FormatError> {
    let n = usize::try_from(inode.size).map_err(|_| FormatError::OutOfRange)?;
    tail(rec)?.get(..n).ok_or(FormatError::Inconsistent)
}

/// Maximum inline data bytes.
pub fn inline_capacity(inode_size: usize, xattr_len: u16) -> usize {
    inode_size.saturating_sub(INODE_FIXED_SIZE + usize::from(xattr_len))
}

/// Logical block → path of pointer indices through the indirect tree.
///
/// With `levels == 0` the result is `[i]`; with `levels = L` the first index
/// selects a tail pointer and each following index selects a pointer within
/// an indirect block of `per_ind` pointers. Returns `None` if `logical` is
/// beyond the tree's capacity.
pub fn ptr_path(
    logical: u64,
    levels: u8,
    tail_ptrs: usize,
    per_ind: usize,
) -> Option<([usize; 5], usize)> {
    let mut path = [0usize; 5];
    let n = usize::from(levels) + 1;
    let per = per_ind as u64;
    let mut rem = logical;
    let mut span: u64 = 1;
    for _ in 0..levels {
        span = span.checked_mul(per)?;
    }
    let top = rem / span;
    if top >= tail_ptrs as u64 {
        return None;
    }
    *path.get_mut(0)? = top as usize;
    rem %= span;
    for slot in path.iter_mut().take(n).skip(1) {
        span /= per;
        *slot = (rem / span) as usize;
        rem %= span;
    }
    Some((path, n))
}

/// Pointers per indirect block of `block_size` bytes.
pub fn ptrs_per_ind(block_size: usize) -> usize {
    crate::block::payload_range(block_size)
        .map(|r| r.len() / BlockPtr::SIZE)
        .unwrap_or(0)
}

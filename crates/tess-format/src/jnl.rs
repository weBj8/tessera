//! Journal log pages and records (§8, §7.9).
//!
//! Page layout (4 KiB):
//!
//! ```text
//! [0, 48)      LogPageHeader
//! [48, 4096)   records, each LogRecordHeader (16 B) + body, padded to 8 B
//! ```
//!
//! A record body larger than one page is split with the `CONT` flag on every
//! fragment except the last, which carries `LAST`. Unsplit records carry
//! `LAST`. Fragments of one record are consecutive and share `lsn_seq`.

use crate::addr::{BlockPtr, DiskAddr};
use crate::codec::{Fixed, Reader, Writer};
use crate::crc::crc32c_skip;
use crate::{FormatError, LOG_PAGE_SIZE};

pub const LOG_MAGIC: u32 = u32::from_le_bytes(*b"TJNL");
pub const PAGE_HDR: usize = 48;
pub const REC_HDR: usize = 16;
/// Maximum bytes of one record fragment (header + body).
pub const MAX_FRAG: usize = LOG_PAGE_SIZE - PAGE_HDR;
pub const MAX_FRAG_BODY: usize = MAX_FRAG - REC_HDR;

pub mod page_flags {
    /// Page ends a commit group.
    pub const COMMIT: u16 = 1;
}

pub mod rec_flags {
    pub const CONT: u8 = 1;
    pub const LAST: u8 = 2;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogPageHeader {
    pub slot: u16,
    /// Seq of the first record starting in this page.
    pub seq: u64,
    pub wrap: u32,
    pub n_records: u16,
    pub flags: u16,
    pub tail_lsn: u64,
    /// Bytes of records in this page (≤ MAX_FRAG).
    pub used: u16,
}

const PAGE_CRC_OFF: usize = 40;

impl LogPageHeader {
    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.u32(LOG_MAGIC)?;
        w.u16(self.slot)?;
        w.u16(self.used)?;
        w.u64(self.seq)?;
        w.u32(self.wrap)?;
        w.u16(self.n_records)?;
        w.u16(self.flags)?;
        w.u64(self.tail_lsn)?;
        w.zeros(8)?;
        w.u32(0)?; // crc
        w.zeros(4)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        if r.u32()? != LOG_MAGIC {
            return Err(FormatError::BadMagic);
        }
        let slot = r.u16()?;
        let used = r.u16()?;
        let seq = r.u64()?;
        let wrap = r.u32()?;
        let n_records = r.u16()?;
        let flags = r.u16()?;
        let tail_lsn = r.u64()?;
        r.zeros(8)?;
        let _crc = r.u32()?;
        r.zeros(4)?;
        if usize::from(used) > MAX_FRAG || flags & !page_flags::COMMIT != 0 {
            return Err(FormatError::OutOfRange);
        }
        Ok(Self {
            slot,
            seq,
            wrap,
            n_records,
            flags,
            tail_lsn,
            used,
        })
    }
}

/// One record fragment inside a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordFrag<'a> {
    pub kind: u8,
    pub flags: u8,
    pub tx: u32,
    pub lsn_seq: u64,
    pub body: &'a [u8],
}

/// Builder for one log page, written in place into a caller buffer of
/// [`LOG_PAGE_SIZE`] bytes (pages never live on the stack: kernel stacks
/// are small).
pub struct PageWriter<'a> {
    buf: &'a mut [u8],
    used: usize,
    n: u16,
}

fn pad8(n: usize) -> usize {
    (n + 7) & !7
}

impl<'a> PageWriter<'a> {
    /// Start an empty page in `buf` (zeroed here).
    pub fn new(buf: &'a mut [u8]) -> Result<Self, FormatError> {
        if buf.len() != LOG_PAGE_SIZE {
            return Err(FormatError::OutOfRange);
        }
        buf.fill(0);
        Ok(Self { buf, used: 0, n: 0 })
    }

    /// Continue a page started earlier in `buf`, whose writer reported
    /// [`Self::position`] `(used, n)`.
    pub fn resume(buf: &'a mut [u8], used: usize, n: u16) -> Result<Self, FormatError> {
        if buf.len() != LOG_PAGE_SIZE || used > MAX_FRAG || !used.is_multiple_of(8) {
            return Err(FormatError::OutOfRange);
        }
        Ok(Self { buf, used, n })
    }

    /// `(bytes of fragments, fragment count)` written so far.
    pub fn position(&self) -> (usize, u16) {
        (self.used, self.n)
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    pub fn free(&self) -> usize {
        MAX_FRAG - self.used
    }

    /// Append one fragment. Returns `NoSpace` if it does not fit.
    pub fn push(
        &mut self,
        kind: u8,
        flags: u8,
        tx: u32,
        lsn_seq: u64,
        body: &[u8],
    ) -> Result<(), FormatError> {
        let len = REC_HDR + body.len();
        if pad8(len) > self.free() || len > usize::from(u16::MAX) {
            return Err(FormatError::NoSpace);
        }
        let off = PAGE_HDR + self.used;
        let dst = self
            .buf
            .get_mut(off..off + pad8(len))
            .ok_or(FormatError::Truncated)?;
        let mut w = Writer::new(dst);
        w.u16(len as u16)?;
        w.u8(kind)?;
        w.u8(flags)?;
        w.u32(tx)?;
        w.u64(lsn_seq)?;
        w.bytes(body)?;
        w.zeros(pad8(len) - len)?;
        self.used += pad8(len);
        self.n += 1;
        Ok(())
    }

    /// Seal the page image in place.
    pub fn finish(
        self,
        slot: u16,
        seq: u64,
        wrap: u32,
        flags: u16,
        tail_lsn: u64,
    ) -> Result<(), FormatError> {
        let h = LogPageHeader {
            slot,
            seq,
            wrap,
            n_records: self.n,
            flags,
            tail_lsn,
            used: self.used as u16,
        };
        {
            let mut w = Writer::new(self.buf.get_mut(..PAGE_HDR).ok_or(FormatError::Truncated)?);
            h.encode(&mut w)?;
        }
        let crc = crc32c_skip(self.buf, PAGE_CRC_OFF);
        crate::codec::put_u32(self.buf, PAGE_CRC_OFF, crc)
    }
}

/// Parse a page: verify CRC, magic, slot and wrap, then iterate fragments.
pub fn parse_page(page: &[u8], slot: u16) -> Result<(LogPageHeader, PageIter<'_>), FormatError> {
    let page = page.get(..LOG_PAGE_SIZE).ok_or(FormatError::Truncated)?;
    let h = LogPageHeader::decode(&mut Reader::new(page))?;
    let stored = crate::codec::get_u32(page, PAGE_CRC_OFF)?;
    if crc32c_skip(page, PAGE_CRC_OFF) != stored {
        return Err(FormatError::BadCrc);
    }
    if h.slot != slot {
        return Err(FormatError::WrongOwner);
    }
    let body = page
        .get(PAGE_HDR..PAGE_HDR + usize::from(h.used))
        .ok_or(FormatError::Truncated)?;
    Ok((
        h,
        PageIter {
            r: Reader::new(body),
            left: h.n_records,
        },
    ))
}

pub struct PageIter<'a> {
    r: Reader<'a>,
    left: u16,
}

impl<'a> Iterator for PageIter<'a> {
    type Item = Result<RecordFrag<'a>, FormatError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left == 0 {
            return None;
        }
        self.left -= 1;
        Some((|| {
            let len = usize::from(self.r.u16()?);
            if len < REC_HDR {
                return Err(FormatError::Inconsistent);
            }
            let kind = self.r.u8()?;
            let flags = self.r.u8()?;
            if flags & !(rec_flags::CONT | rec_flags::LAST) != 0
                || (flags & rec_flags::CONT != 0) == (flags & rec_flags::LAST != 0)
            {
                return Err(FormatError::Inconsistent);
            }
            let tx = self.r.u32()?;
            let lsn_seq = self.r.u64()?;
            let body = self.r.take(len - REC_HDR)?;
            self.r.zeros(pad8(len) - len)?;
            Ok(RecordFrag {
                kind,
                flags,
                tx,
                lsn_seq,
                body,
            })
        })())
    }
}

/// Record kinds (§7.9).
pub mod kind {
    pub const TX_BEGIN: u8 = 1;
    pub const TX_END: u8 = 2;
    pub const INODE_INIT: u8 = 10;
    pub const INODE_SET: u8 = 11;
    pub const INODE_FREE: u8 = 12;
    pub const INODE_TAIL: u8 = 13;
    pub const PTR_SET: u8 = 20;
    pub const PTR_SET_RUN: u8 = 21;
    pub const DIR_INSERT: u8 = 30;
    pub const DIR_REMOVE: u8 = 31;
    pub const DIR_SPLIT: u8 = 32;
    pub const DIR_SET_DEPTH: u8 = 33;
    pub const ALLOC_SET: u8 = 40;
    pub const ALLOC_CLEAR: u8 = 41;
    pub const INO_ALLOC_SET: u8 = 42;
    pub const INO_ALLOC_CLEAR: u8 = 43;
    pub const XATTR_SET: u8 = 50;
    pub const XATTR_REMOVE: u8 = 51;
    pub const QUOTA_DELTA: u8 = 60;
    pub const BLOCK_IMAGE: u8 = 70;
    /// A block image of a metadata block with other copies (§12).
    pub const BLOCK_IMAGE_COPIES: u8 = 71;
    /// Blocks of a file with copies that writes may have in flight (§12.4a).
    pub const WRITE_INTENT: u8 = 72;
    /// File data of a small synchronous write, logged before its home
    /// write (the write cache, §8.6).
    pub const DATA_IMAGE: u8 = 73;
    /// A logged piece is home: replay skips it (§8.6).
    pub const DATA_RETIRED: u8 = 74;
    /// A lazy group: a replay applies the images of every group from
    /// the one named on (§8.6).
    pub const IMAGES_FROM: u8 = 75;
    /// Physiological logical redo byte-span delta for an existing metadata
    /// unit (`INCOMPAT_LOGICAL_LOG`, §8.1).
    pub const UNIT_PATCH: u8 = 76;
    /// Newly allocated relocation copy (`move_alloc`) not yet switched by
    /// `move_switch` (§7.9): replay frees it if unreferenced.
    pub const MOVE_INTENT: u8 = 77;
    pub const ORPHAN_ADD: u8 = 80;
    pub const ORPHAN_DEL: u8 = 81;
    pub const CHECKPOINT: u8 = 90;
}

/// Maximum value length of an inline `XattrSet` record.
pub const MAX_XATTR_INLINE: usize = 2048;

/// A decoded journal record. Variable-length parts borrow from the
/// (reassembled) record body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LogRecord<'a> {
    TxBegin,
    TxEnd {
        n_records: u32,
    },
    /// `image` is the 256-byte fixed inode part as encoded on disk.
    InodeInit {
        ino: u64,
        igen: u32,
        image: &'a [u8],
    },
    /// `values` packed in mask bit order (see [`inode_set_mask`]).
    InodeSet {
        ino: u64,
        igen: u32,
        mask: u32,
        values: &'a [u8],
    },
    InodeFree {
        ino: u64,
        igen: u32,
    },
    InodeTail {
        ino: u64,
        igen: u32,
        off: u16,
        bytes: &'a [u8],
    },
    PtrSet {
        ino: u64,
        logical: u64,
        level: u8,
        slot: u32,
        ptr: BlockPtr,
    },
    /// `ptrs` is `count` encoded `BlockPtr`s.
    PtrSetRun {
        ino: u64,
        logical: u64,
        level: u8,
        count: u32,
        ptrs: &'a [u8],
    },
    DirInsert {
        dir: u64,
        bucket: u64,
        ino: u64,
        igen: u32,
        hash: u64,
        coll: u16,
        ftype: u8,
        name: &'a [u8],
    },
    DirRemove {
        dir: u64,
        bucket: u64,
        hash: u64,
        name: &'a [u8],
    },
    DirSplit {
        dir: u64,
        from: u64,
        to: u64,
        new_depth: u8,
    },
    DirSetDepth {
        dir: u64,
        max_depth: u8,
    },
    AllocSet {
        pool: u16,
        region: u32,
        disk: u32,
        sub: u64,
        n: u32,
    },
    AllocClear {
        pool: u16,
        region: u32,
        disk: u32,
        sub: u64,
        n: u32,
    },
    InoAllocSet {
        region: u32,
        ino: u64,
    },
    InoAllocClear {
        region: u32,
        ino: u64,
    },
    XattrSet {
        ino: u64,
        ns: u8,
        name: &'a [u8],
        value: &'a [u8],
    },
    XattrRemove {
        ino: u64,
        ns: u8,
        name: &'a [u8],
    },
    QuotaDelta {
        kind: u8,
        id: u32,
        bytes: i64,
        inodes: i64,
    },
    BlockImage {
        addr: DiskAddr,
        block_type: u16,
        image: &'a [u8],
    },
    /// [`LogRecord::BlockImage`] of a block with other copies at `alt`
    /// (`DiskAddr::NULL`: none): replay writes every copy.
    BlockImageCopies {
        addr: DiskAddr,
        alt: [DiskAddr; 2],
        block_type: u16,
        image: &'a [u8],
    },
    /// Bytes of block `logical` of file `ino` at `addr` and its other
    /// copies `alt` (`DiskAddr::NULL`: none), written to the journal
    /// before their home location (the write cache, §8.6): replay writes
    /// every copy.
    DataImage {
        id: u64,
        addr: DiskAddr,
        alt: [DiskAddr; 2],
        ino: u64,
        logical: u64,
        data: &'a [u8],
    },
    /// The piece `id` a `DataImage` logged is written home (on every copy
    /// not down) and flushed: a replay skips it (§8.6).
    DataRetired {
        id: u64,
    },
    /// Physiological logical redo delta for an existing metadata unit (§8.1,
    /// `INCOMPAT_LOGICAL_LOG`): `spans` encodes compact `(off: u32, len: u32,
    /// bytes[len])` patches applied idempotently when on-disk `lsn < target_lsn`.
    UnitPatch {
        addr: DiskAddr,
        alt: [DiskAddr; 2],
        block_type: u16,
        unit_len: u32,
        target_lsn: u64,
        spans: &'a [u8],
    },
    /// The group's units are home but not flushed before the next full
    /// group, nor are those of the groups since the one starting at `lsn`
    /// (its `TxBegin`): a replay applies the images of every complete
    /// group from that one on, in order (§8.6). First after `TxBegin`.
    ImagesFrom {
        lsn: u64,
    },
    /// Blocks `first..first + count` of `ino` (inode 0: every file) may
    /// have writes in flight to their copies (§12.4a).
    WriteIntent {
        ino: u64,
        first: u64,
        count: u32,
    },
    /// Newly allocated relocation copy (`move_alloc`) for `(ino, logical)`
    /// whose pointer has not yet been switched (`move_switch`, §7.9).
    MoveIntent {
        ino: u64,
        logical: u64,
        addr: DiskAddr,
        nsub: u16,
    },
    OrphanAdd {
        fileset: u32,
        ino: u64,
    },
    OrphanDel {
        fileset: u32,
        ino: u64,
    },
    Checkpoint {
        tail_lsn: u64,
        dirty_blocks: u32,
    },
}

/// `InodeSet` mask bits, in value packing order.
pub mod inode_set_mask {
    pub const MODE: u32 = 1 << 0; // u32
    pub const NLINK: u32 = 1 << 1; // u32
    pub const UID: u32 = 1 << 2; // u32
    pub const GID: u32 = 1 << 3; // u32
    pub const SIZE: u32 = 1 << 4; // u64
    pub const NSUB: u32 = 1 << 5; // u64
    pub const ATIME: u32 = 1 << 6; // Ts (16)
    pub const MTIME: u32 = 1 << 7; // Ts
    pub const CTIME: u32 = 1 << 8; // Ts
    pub const BTIME: u32 = 1 << 9; // Ts
    pub const FLAGS: u32 = 1 << 10; // u32
    pub const POOL: u32 = 1 << 11; // u16
    pub const REPL: u32 = 1 << 12; // u16: data | meta << 8
    pub const LEVELS: u32 = 1 << 13; // u8 padded to 8
    pub const CHANGE_COUNT: u32 = 1 << 14; // u64
    pub const DIR_MAX_DEPTH: u32 = 1 << 15; // u8 padded to 8
    pub const XATTR_LEN: u32 = 1 << 16; // u16
    pub const ALL: u32 = (1 << 17) - 1;
    /// Encoded size per bit, in bit order.
    pub const SIZES: [usize; 17] = [4, 4, 4, 4, 8, 8, 16, 16, 16, 16, 4, 2, 2, 8, 8, 8, 2];

    pub fn values_len(mask: u32) -> usize {
        SIZES
            .iter()
            .enumerate()
            .filter(|(i, _)| mask >> i & 1 == 1)
            .map(|(_, s)| *s)
            .sum()
    }
}

fn check_tail(r: &Reader<'_>) -> Result<(), FormatError> {
    if r.remaining() == 0 {
        Ok(())
    } else {
        Err(FormatError::Inconsistent)
    }
}

fn name<'a>(r: &mut Reader<'a>, len: u8) -> Result<&'a [u8], FormatError> {
    if len == 0 {
        return Err(FormatError::Inconsistent);
    }
    r.take(usize::from(len))
}

impl<'a> LogRecord<'a> {
    /// Decode a complete (reassembled) record body.
    pub fn decode(k: u8, body: &'a [u8]) -> Result<Self, FormatError> {
        use kind::*;
        let mut r = Reader::new(body);
        let rec = match k {
            TX_BEGIN => Self::TxBegin,
            TX_END => Self::TxEnd {
                n_records: r.u32()?,
            },
            INODE_INIT => {
                let ino = r.u64()?;
                let igen = r.u32()?;
                r.zeros(4)?;
                Self::InodeInit {
                    ino,
                    igen,
                    image: r.take(crate::inode::INODE_FIXED_SIZE)?,
                }
            }
            INODE_SET => {
                let ino = r.u64()?;
                let igen = r.u32()?;
                let mask = r.u32()?;
                if mask & !inode_set_mask::ALL != 0 || mask == 0 {
                    return Err(FormatError::Inconsistent);
                }
                Self::InodeSet {
                    ino,
                    igen,
                    mask,
                    values: r.take(inode_set_mask::values_len(mask))?,
                }
            }
            INODE_FREE => {
                let ino = r.u64()?;
                let igen = r.u32()?;
                r.zeros(4)?;
                Self::InodeFree { ino, igen }
            }
            INODE_TAIL => {
                let ino = r.u64()?;
                let igen = r.u32()?;
                let off = r.u16()?;
                let len = r.u16()?;
                Self::InodeTail {
                    ino,
                    igen,
                    off,
                    bytes: r.take(usize::from(len))?,
                }
            }
            PTR_SET => {
                let ino = r.u64()?;
                let logical = r.u64()?;
                let level = r.u8()?;
                r.zeros(3)?;
                let slot = r.u32()?;
                Self::PtrSet {
                    ino,
                    logical,
                    level,
                    slot,
                    ptr: r.get()?,
                }
            }
            PTR_SET_RUN => {
                let ino = r.u64()?;
                let logical = r.u64()?;
                let level = r.u8()?;
                r.zeros(3)?;
                let count = r.u32()?;
                let n = (count as usize)
                    .checked_mul(BlockPtr::SIZE)
                    .ok_or(FormatError::OutOfRange)?;
                let ptrs = r.take(n)?;
                // Validate each pointer now so appliers can trust them.
                for c in ptrs.as_chunks::<{ BlockPtr::SIZE }>().0 {
                    BlockPtr::from_bytes(c)?;
                }
                Self::PtrSetRun {
                    ino,
                    logical,
                    level,
                    count,
                    ptrs,
                }
            }
            DIR_INSERT => {
                let dir = r.u64()?;
                let bucket = r.u64()?;
                let ino = r.u64()?;
                let hash = r.u64()?;
                let igen = r.u32()?;
                let coll = r.u16()?;
                let ftype = r.u8()?;
                let nl = r.u8()?;
                Self::DirInsert {
                    dir,
                    bucket,
                    ino,
                    igen,
                    hash,
                    coll,
                    ftype,
                    name: name(&mut r, nl)?,
                }
            }
            DIR_REMOVE => {
                let dir = r.u64()?;
                let bucket = r.u64()?;
                let hash = r.u64()?;
                let nl = r.u8()?;
                r.zeros(7)?;
                Self::DirRemove {
                    dir,
                    bucket,
                    hash,
                    name: name(&mut r, nl)?,
                }
            }
            DIR_SPLIT => {
                let dir = r.u64()?;
                let from = r.u64()?;
                let to = r.u64()?;
                let new_depth = r.u8()?;
                r.zeros(7)?;
                if new_depth == 0 || new_depth > 63 {
                    return Err(FormatError::OutOfRange);
                }
                Self::DirSplit {
                    dir,
                    from,
                    to,
                    new_depth,
                }
            }
            DIR_SET_DEPTH => {
                let dir = r.u64()?;
                let max_depth = r.u8()?;
                r.zeros(7)?;
                Self::DirSetDepth { dir, max_depth }
            }
            ALLOC_SET | ALLOC_CLEAR => {
                let pool = r.u16()?;
                r.zeros(2)?;
                let region = r.u32()?;
                let disk = r.u32()?;
                r.zeros(4)?;
                let sub = r.u64()?;
                let n = r.u32()?;
                r.zeros(4)?;
                if disk == 0 || n == 0 {
                    return Err(FormatError::OutOfRange);
                }
                if k == ALLOC_SET {
                    Self::AllocSet {
                        pool,
                        region,
                        disk,
                        sub,
                        n,
                    }
                } else {
                    Self::AllocClear {
                        pool,
                        region,
                        disk,
                        sub,
                        n,
                    }
                }
            }
            INO_ALLOC_SET | INO_ALLOC_CLEAR => {
                let region = r.u32()?;
                r.zeros(4)?;
                let ino = r.u64()?;
                if k == INO_ALLOC_SET {
                    Self::InoAllocSet { region, ino }
                } else {
                    Self::InoAllocClear { region, ino }
                }
            }
            XATTR_SET => {
                let ino = r.u64()?;
                let ns = r.u8()?;
                let nl = r.u8()?;
                let vl = usize::from(r.u16()?);
                r.zeros(4)?;
                if vl > MAX_XATTR_INLINE {
                    return Err(FormatError::OutOfRange);
                }
                let name = name(&mut r, nl)?;
                Self::XattrSet {
                    ino,
                    ns,
                    name,
                    value: r.take(vl)?,
                }
            }
            XATTR_REMOVE => {
                let ino = r.u64()?;
                let ns = r.u8()?;
                let nl = r.u8()?;
                r.zeros(6)?;
                Self::XattrRemove {
                    ino,
                    ns,
                    name: name(&mut r, nl)?,
                }
            }
            QUOTA_DELTA => {
                let kind = r.u8()?;
                r.zeros(3)?;
                let id = r.u32()?;
                Self::QuotaDelta {
                    kind,
                    id,
                    bytes: r.i64()?,
                    inodes: r.i64()?,
                }
            }
            BLOCK_IMAGE => {
                let addr = r.get()?;
                r.zeros(4)?;
                let block_type = r.u16()?;
                r.zeros(2)?;
                let len = r.u32()? as usize;
                Self::BlockImage {
                    addr,
                    block_type,
                    image: r.take(len)?,
                }
            }
            BLOCK_IMAGE_COPIES => {
                let addr = r.get()?;
                let alt = [r.get()?, r.get()?];
                r.zeros(4)?;
                let block_type = r.u16()?;
                r.zeros(2)?;
                let len = r.u32()? as usize;
                Self::BlockImageCopies {
                    addr,
                    alt,
                    block_type,
                    image: r.take(len)?,
                }
            }
            DATA_RETIRED => Self::DataRetired { id: r.u64()? },
            IMAGES_FROM => Self::ImagesFrom { lsn: r.u64()? },
            UNIT_PATCH => {
                let addr = r.get()?;
                let alt = [r.get()?, r.get()?];
                r.zeros(4)?;
                let block_type = r.u16()?;
                r.zeros(2)?;
                let unit_len = r.u32()?;
                let target_lsn = r.u64()?;
                let slen = r.u32()? as usize;
                r.zeros(4)?;
                if unit_len == 0 || slen == 0 {
                    return Err(FormatError::OutOfRange);
                }
                let spans = r.take(slen)?;
                validate_unit_patch_spans(unit_len as usize, spans)?;
                Self::UnitPatch {
                    addr,
                    alt,
                    block_type,
                    unit_len,
                    target_lsn,
                    spans,
                }
            }
            DATA_IMAGE => {
                let id = r.u64()?;
                let addr = r.get()?;
                let alt = [r.get()?, r.get()?];
                r.zeros(4)?;
                let ino = r.u64()?;
                let logical = r.u64()?;
                let len = r.u32()? as usize;
                r.zeros(4)?;
                Self::DataImage {
                    id,
                    addr,
                    alt,
                    ino,
                    logical,
                    data: r.take(len)?,
                }
            }
            WRITE_INTENT => {
                let ino = r.u64()?;
                let first = r.u64()?;
                let count = r.u32()?;
                r.zeros(4)?;
                Self::WriteIntent { ino, first, count }
            }
            MOVE_INTENT => {
                let ino = r.u64()?;
                let logical = r.u64()?;
                let addr = r.get()?;
                let nsub = r.u16()?;
                r.zeros(2)?;
                if nsub == 0 {
                    return Err(FormatError::OutOfRange);
                }
                Self::MoveIntent {
                    ino,
                    logical,
                    addr,
                    nsub,
                }
            }
            ORPHAN_ADD | ORPHAN_DEL => {
                let fileset = r.u32()?;
                r.zeros(4)?;
                let ino = r.u64()?;
                if k == ORPHAN_ADD {
                    Self::OrphanAdd { fileset, ino }
                } else {
                    Self::OrphanDel { fileset, ino }
                }
            }
            CHECKPOINT => {
                let tail_lsn = r.u64()?;
                let dirty_blocks = r.u32()?;
                r.zeros(4)?;
                Self::Checkpoint {
                    tail_lsn,
                    dirty_blocks,
                }
            }
            _ => return Err(FormatError::BadEnum),
        };
        check_tail(&r)?;
        Ok(rec)
    }

    pub fn kind(&self) -> u8 {
        use kind::*;
        match self {
            Self::TxBegin => TX_BEGIN,
            Self::TxEnd { .. } => TX_END,
            Self::InodeInit { .. } => INODE_INIT,
            Self::InodeSet { .. } => INODE_SET,
            Self::InodeFree { .. } => INODE_FREE,
            Self::InodeTail { .. } => INODE_TAIL,
            Self::PtrSet { .. } => PTR_SET,
            Self::PtrSetRun { .. } => PTR_SET_RUN,
            Self::DirInsert { .. } => DIR_INSERT,
            Self::DirRemove { .. } => DIR_REMOVE,
            Self::DirSplit { .. } => DIR_SPLIT,
            Self::DirSetDepth { .. } => DIR_SET_DEPTH,
            Self::AllocSet { .. } => ALLOC_SET,
            Self::AllocClear { .. } => ALLOC_CLEAR,
            Self::InoAllocSet { .. } => INO_ALLOC_SET,
            Self::InoAllocClear { .. } => INO_ALLOC_CLEAR,
            Self::XattrSet { .. } => XATTR_SET,
            Self::XattrRemove { .. } => XATTR_REMOVE,
            Self::QuotaDelta { .. } => QUOTA_DELTA,
            Self::BlockImage { .. } => BLOCK_IMAGE,
            Self::BlockImageCopies { .. } => BLOCK_IMAGE_COPIES,
            Self::DataImage { .. } => DATA_IMAGE,
            Self::DataRetired { .. } => DATA_RETIRED,
            Self::ImagesFrom { .. } => IMAGES_FROM,
            Self::UnitPatch { .. } => UNIT_PATCH,
            Self::WriteIntent { .. } => WRITE_INTENT,
            Self::MoveIntent { .. } => MOVE_INTENT,
            Self::OrphanAdd { .. } => ORPHAN_ADD,
            Self::OrphanDel { .. } => ORPHAN_DEL,
            Self::Checkpoint { .. } => CHECKPOINT,
        }
    }

    /// Encoded body length.
    pub fn body_len(&self) -> usize {
        match self {
            Self::TxBegin => 0,
            Self::TxEnd { .. } => 4,
            Self::InodeInit { .. } => 16 + crate::inode::INODE_FIXED_SIZE,
            Self::InodeSet { mask, .. } => 16 + inode_set_mask::values_len(*mask),
            Self::InodeFree { .. } => 16,
            Self::InodeTail { bytes, .. } => 16 + bytes.len(),
            Self::PtrSet { .. } => 24 + BlockPtr::SIZE,
            Self::PtrSetRun { ptrs, .. } => 24 + ptrs.len(),
            Self::DirInsert { name, .. } => 40 + name.len(),
            Self::DirRemove { name, .. } => 32 + name.len(),
            Self::DirSplit { .. } => 32,
            Self::DirSetDepth { .. } => 16,
            Self::AllocSet { .. } | Self::AllocClear { .. } => 32,
            Self::InoAllocSet { .. } | Self::InoAllocClear { .. } => 16,
            Self::XattrSet { name, value, .. } => 16 + name.len() + value.len(),
            Self::XattrRemove { name, .. } => 16 + name.len(),
            Self::QuotaDelta { .. } => 24,
            Self::BlockImage { image, .. } => 24 + image.len(),
            Self::BlockImageCopies { image, .. } => 48 + image.len(),
            Self::DataImage { data, .. } => 72 + data.len(),
            Self::DataRetired { .. } | Self::ImagesFrom { .. } => 8,
            Self::UnitPatch { spans, .. } => 64 + spans.len(),
            Self::WriteIntent { .. } => 24,
            Self::MoveIntent { .. } => 16 + DiskAddr::SIZE + 4,
            Self::OrphanAdd { .. } | Self::OrphanDel { .. } => 16,
            Self::Checkpoint { .. } => 16,
        }
    }

    /// Encode the body into `w`. Re-decoding the output yields `self`.
    pub fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        let short = |n: usize| u8::try_from(n).map_err(|_| FormatError::OutOfRange);
        match self {
            Self::TxBegin => {}
            Self::TxEnd { n_records } => w.u32(*n_records)?,
            Self::InodeInit { ino, igen, image } => {
                if image.len() != crate::inode::INODE_FIXED_SIZE {
                    return Err(FormatError::OutOfRange);
                }
                w.u64(*ino)?;
                w.u32(*igen)?;
                w.zeros(4)?;
                w.bytes(image)?;
            }
            Self::InodeSet {
                ino,
                igen,
                mask,
                values,
            } => {
                if values.len() != inode_set_mask::values_len(*mask) {
                    return Err(FormatError::OutOfRange);
                }
                w.u64(*ino)?;
                w.u32(*igen)?;
                w.u32(*mask)?;
                w.bytes(values)?;
            }
            Self::InodeFree { ino, igen } => {
                w.u64(*ino)?;
                w.u32(*igen)?;
                w.zeros(4)?;
            }
            Self::InodeTail {
                ino,
                igen,
                off,
                bytes,
            } => {
                w.u64(*ino)?;
                w.u32(*igen)?;
                w.u16(*off)?;
                w.u16(u16::try_from(bytes.len()).map_err(|_| FormatError::OutOfRange)?)?;
                w.bytes(bytes)?;
            }
            Self::PtrSet {
                ino,
                logical,
                level,
                slot,
                ptr,
            } => {
                w.u64(*ino)?;
                w.u64(*logical)?;
                w.u8(*level)?;
                w.zeros(3)?;
                w.u32(*slot)?;
                w.put(ptr)?;
            }
            Self::PtrSetRun {
                ino,
                logical,
                level,
                count,
                ptrs,
            } => {
                if ptrs.len() != *count as usize * BlockPtr::SIZE {
                    return Err(FormatError::OutOfRange);
                }
                w.u64(*ino)?;
                w.u64(*logical)?;
                w.u8(*level)?;
                w.zeros(3)?;
                w.u32(*count)?;
                w.bytes(ptrs)?;
            }
            Self::DirInsert {
                dir,
                bucket,
                ino,
                igen,
                hash,
                coll,
                ftype,
                name,
            } => {
                w.u64(*dir)?;
                w.u64(*bucket)?;
                w.u64(*ino)?;
                w.u64(*hash)?;
                w.u32(*igen)?;
                w.u16(*coll)?;
                w.u8(*ftype)?;
                w.u8(short(name.len())?)?;
                w.bytes(name)?;
            }
            Self::DirRemove {
                dir,
                bucket,
                hash,
                name,
            } => {
                w.u64(*dir)?;
                w.u64(*bucket)?;
                w.u64(*hash)?;
                w.u8(short(name.len())?)?;
                w.zeros(7)?;
                w.bytes(name)?;
            }
            Self::DirSplit {
                dir,
                from,
                to,
                new_depth,
            } => {
                w.u64(*dir)?;
                w.u64(*from)?;
                w.u64(*to)?;
                w.u8(*new_depth)?;
                w.zeros(7)?;
            }
            Self::DirSetDepth { dir, max_depth } => {
                w.u64(*dir)?;
                w.u8(*max_depth)?;
                w.zeros(7)?;
            }
            Self::AllocSet {
                pool,
                region,
                disk,
                sub,
                n,
            }
            | Self::AllocClear {
                pool,
                region,
                disk,
                sub,
                n,
            } => {
                w.u16(*pool)?;
                w.zeros(2)?;
                w.u32(*region)?;
                w.u32(*disk)?;
                w.zeros(4)?;
                w.u64(*sub)?;
                w.u32(*n)?;
                w.zeros(4)?;
            }
            Self::InoAllocSet { region, ino } | Self::InoAllocClear { region, ino } => {
                w.u32(*region)?;
                w.zeros(4)?;
                w.u64(*ino)?;
            }
            Self::XattrSet {
                ino,
                ns,
                name,
                value,
            } => {
                w.u64(*ino)?;
                w.u8(*ns)?;
                w.u8(short(name.len())?)?;
                w.u16(u16::try_from(value.len()).map_err(|_| FormatError::OutOfRange)?)?;
                w.zeros(4)?;
                w.bytes(name)?;
                w.bytes(value)?;
            }
            Self::XattrRemove { ino, ns, name } => {
                w.u64(*ino)?;
                w.u8(*ns)?;
                w.u8(short(name.len())?)?;
                w.zeros(6)?;
                w.bytes(name)?;
            }
            Self::QuotaDelta {
                kind,
                id,
                bytes,
                inodes,
            } => {
                w.u8(*kind)?;
                w.zeros(3)?;
                w.u32(*id)?;
                w.i64(*bytes)?;
                w.i64(*inodes)?;
            }
            Self::BlockImage {
                addr,
                block_type,
                image,
            } => {
                w.put(addr)?;
                w.zeros(4)?;
                w.u16(*block_type)?;
                w.zeros(2)?;
                w.u32(u32::try_from(image.len()).map_err(|_| FormatError::OutOfRange)?)?;
                w.bytes(image)?;
            }
            Self::BlockImageCopies {
                addr,
                alt,
                block_type,
                image,
            } => {
                w.put(addr)?;
                w.put(&alt[0])?;
                w.put(&alt[1])?;
                w.zeros(4)?;
                w.u16(*block_type)?;
                w.zeros(2)?;
                w.u32(u32::try_from(image.len()).map_err(|_| FormatError::OutOfRange)?)?;
                w.bytes(image)?;
            }
            Self::DataRetired { id } => w.u64(*id)?,
            Self::ImagesFrom { lsn } => w.u64(*lsn)?,
            Self::UnitPatch {
                addr,
                alt,
                block_type,
                unit_len,
                target_lsn,
                spans,
            } => {
                if *unit_len == 0 || spans.is_empty() {
                    return Err(FormatError::OutOfRange);
                }
                w.put(addr)?;
                w.put(&alt[0])?;
                w.put(&alt[1])?;
                w.zeros(4)?;
                w.u16(*block_type)?;
                w.zeros(2)?;
                w.u32(*unit_len)?;
                w.u64(*target_lsn)?;
                w.u32(u32::try_from(spans.len()).map_err(|_| FormatError::OutOfRange)?)?;
                w.zeros(4)?;
                w.bytes(spans)?;
            }
            Self::DataImage {
                id,
                addr,
                alt,
                ino,
                logical,
                data,
            } => {
                w.u64(*id)?;
                w.put(addr)?;
                w.put(&alt[0])?;
                w.put(&alt[1])?;
                w.zeros(4)?;
                w.u64(*ino)?;
                w.u64(*logical)?;
                w.u32(u32::try_from(data.len()).map_err(|_| FormatError::OutOfRange)?)?;
                w.zeros(4)?;
                w.bytes(data)?;
            }
            Self::WriteIntent { ino, first, count } => {
                w.u64(*ino)?;
                w.u64(*first)?;
                w.u32(*count)?;
                w.zeros(4)?;
            }
            Self::MoveIntent {
                ino,
                logical,
                addr,
                nsub,
            } => {
                if *nsub == 0 {
                    return Err(FormatError::OutOfRange);
                }
                w.u64(*ino)?;
                w.u64(*logical)?;
                w.put(addr)?;
                w.u16(*nsub)?;
                w.zeros(2)?;
            }
            Self::OrphanAdd { fileset, ino } | Self::OrphanDel { fileset, ino } => {
                w.u32(*fileset)?;
                w.zeros(4)?;
                w.u64(*ino)?;
            }
            Self::Checkpoint {
                tail_lsn,
                dirty_blocks,
            } => {
                w.u64(*tail_lsn)?;
                w.u32(*dirty_blocks)?;
                w.zeros(4)?;
            }
        }
        Ok(())
    }
}

/// Validate encoded `UnitPatch` spans (`(off: u32, len: u32, bytes[len])`
/// repeated) against `unit_len` (§8.1).
pub fn validate_unit_patch_spans(unit_len: usize, spans: &[u8]) -> Result<(), FormatError> {
    let mut r = Reader::new(spans);
    let mut count = 0usize;
    while r.remaining() > 0 {
        let off = r.u32()? as usize;
        let len = r.u32()? as usize;
        if len == 0 {
            return Err(FormatError::Inconsistent);
        }
        let end = off.checked_add(len).ok_or(FormatError::OutOfRange)?;
        if end > unit_len {
            return Err(FormatError::OutOfRange);
        }
        let _ = r.take(len)?;
        count += 1;
    }
    if count == 0 {
        return Err(FormatError::Inconsistent);
    }
    Ok(())
}

/// Encode changed byte spans between `base` and `cur` (same length) into `out`
/// as repeated `(off: u32, len: u32, bytes)` entries (§8.1).
///
/// Adjacent differing spans separated by at most 16 equal bytes are coalesced
/// to avoid per-span header overhead. Returns `Some(written)` iff `cur`
/// differs from `base` and the encoded spans fit within `out` (callers pass a
/// buffer bounded to `< unit.len() / 2` so wide rewrites fall back to full
/// block images).
pub fn encode_unit_patch_spans(base: &[u8], cur: &[u8], out: &mut [u8]) -> Option<usize> {
    const MERGE_GAP: usize = 16;
    if base.len() != cur.len() || cur.is_empty() {
        return None;
    }
    let n = cur.len();
    let mut pos = 0usize;
    let mut i = 0usize;
    while i < n {
        if base.get(i) == cur.get(i) {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while i < n {
            if base.get(i) != cur.get(i) {
                i += 1;
                continue;
            }
            // Look ahead up to MERGE_GAP bytes for another difference.
            let mut gap = 0usize;
            while gap < MERGE_GAP && i + gap < n && base.get(i + gap) == cur.get(i + gap) {
                gap += 1;
            }
            if gap < MERGE_GAP && i + gap < n {
                i += gap + 1;
            } else {
                break;
            }
        }
        let len = i - start;
        let need = 8 + len;
        let dst = out.get_mut(pos..pos.checked_add(need)?)?;
        let mut w = Writer::new(dst);
        w.u32(u32::try_from(start).ok()?).ok()?;
        w.u32(u32::try_from(len).ok()?).ok()?;
        w.bytes(cur.get(start..i)?).ok()?;
        pos += need;
    }
    if pos == 0 { None } else { Some(pos) }
}

/// Apply validated `UnitPatch` spans onto `unit` in place (§8.1).
pub fn apply_unit_patch_spans(unit: &mut [u8], spans: &[u8]) -> Result<(), FormatError> {
    let mut r = Reader::new(spans);
    while r.remaining() > 0 {
        let off = r.u32()? as usize;
        let len = r.u32()? as usize;
        let end = off.checked_add(len).ok_or(FormatError::OutOfRange)?;
        let bytes = r.take(len)?;
        unit.get_mut(off..end)
            .ok_or(FormatError::OutOfRange)?
            .copy_from_slice(bytes);
    }
    Ok(())
}

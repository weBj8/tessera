//! Metadata block header and trailer (§7.3).
//!
//! Layout of every metadata block of size `n`:
//!
//! ```text
//! [0, 56)        BlockHeader
//! [56, n - 32)   payload (type specific)
//! [n - 32, n)    BlockTrailer: 4 recent-writer LSNs
//! ```
//!
//! The CRC32C covers the whole block with the header's `crc32c` field zero.

use crate::FormatError;
use crate::codec::{Fixed, Reader, Writer};
use crate::crc::crc32c_skip;

/// LSN: `(slot: 12 bits, seq: 52 bits)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Lsn(pub u64);

impl Lsn {
    pub const SLOT_BITS: u32 = 12;
    pub const SEQ_BITS: u32 = 52;
    pub const MAX_SLOT: u16 = (1 << Self::SLOT_BITS) - 1;
    pub const MAX_SEQ: u64 = (1 << Self::SEQ_BITS) - 1;
    pub const ZERO: Self = Self(0);

    /// Build an LSN. Returns `None` if a component is out of range.
    pub fn new(slot: u16, seq: u64) -> Option<Self> {
        if slot > Self::MAX_SLOT || seq > Self::MAX_SEQ {
            return None;
        }
        Some(Self((u64::from(slot) << Self::SEQ_BITS) | seq))
    }

    pub fn slot(self) -> u16 {
        (self.0 >> Self::SEQ_BITS) as u16
    }

    pub fn seq(self) -> u64 {
        self.0 & Self::MAX_SEQ
    }
}

/// Metadata block types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
pub enum BlockType {
    Desc = 1,
    Inode = 2,
    Ind = 3,
    Dir = 4,
    Alloc = 5,
    Jnl = 6,
    Xattr = 7,
    Quota = 8,
    DiskTab = 9,
    PoolTab = 10,
    JnlTab = 11,
    FsetTab = 12,
    SnapTab = 13,
    Policy = 14,
    InoAlloc = 15,
    Mul = 16,
    Orphan = 17,
    DirDedup = 18,
}

impl BlockType {
    pub fn from_u16(v: u16) -> Result<Self, FormatError> {
        use BlockType::*;
        Ok(match v {
            1 => Desc,
            2 => Inode,
            3 => Ind,
            4 => Dir,
            5 => Alloc,
            6 => Jnl,
            7 => Xattr,
            8 => Quota,
            9 => DiskTab,
            10 => PoolTab,
            11 => JnlTab,
            12 => FsetTab,
            13 => SnapTab,
            14 => Policy,
            15 => InoAlloc,
            16 => Mul,
            17 => Orphan,
            18 => DirDedup,
            _ => return Err(FormatError::BadEnum),
        })
    }

    /// Per-type magic: "TE" followed by a two-letter tag, little-endian.
    pub fn magic(self) -> u32 {
        let tag: [u8; 2] = match self {
            Self::Desc => *b"DS",
            Self::Inode => *b"IN",
            Self::Ind => *b"ID",
            Self::Dir => *b"DR",
            Self::Alloc => *b"AL",
            Self::Jnl => *b"JN",
            Self::Xattr => *b"XA",
            Self::Quota => *b"QU",
            Self::DiskTab => *b"DT",
            Self::PoolTab => *b"PT",
            Self::JnlTab => *b"JT",
            Self::FsetTab => *b"FT",
            Self::SnapTab => *b"ST",
            Self::Policy => *b"PO",
            Self::InoAlloc => *b"IA",
            Self::Mul => *b"MU",
            Self::Orphan => *b"OR",
            Self::DirDedup => *b"DD",
        };
        u32::from_le_bytes([b'T', b'E', tag[0], tag[1]])
    }
}

pub const BLOCK_HEADER_VERSION: u8 = 1;

/// Common header of every metadata block. 56 bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockHeader {
    pub block_type: BlockType,
    pub version: u8,
    /// Indirection level for IND blocks; bucket depth for DIR blocks; else 0.
    pub level: u8,
    pub fs_id_lo: u64,
    pub owner_ino: u64,
    pub owner_gen: u32,
    pub logical: u64,
    pub lsn: Lsn,
    pub crc32c: u32,
}

impl BlockHeader {
    pub const CRC_OFFSET: usize = 48;

    pub fn new(
        block_type: BlockType,
        fs_id_lo: u64,
        owner_ino: u64,
        owner_gen: u32,
        logical: u64,
    ) -> Self {
        Self {
            block_type,
            version: BLOCK_HEADER_VERSION,
            level: 0,
            fs_id_lo,
            owner_ino,
            owner_gen,
            logical,
            lsn: Lsn::ZERO,
            crc32c: 0,
        }
    }
}

impl Fixed for BlockHeader {
    const SIZE: usize = 56;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        w.u32(self.block_type.magic())?;
        w.u16(self.block_type as u16)?;
        w.u8(self.version)?;
        w.u8(self.level)?;
        w.u64(self.fs_id_lo)?;
        w.u64(self.owner_ino)?;
        w.u32(self.owner_gen)?;
        w.zeros(4)?;
        w.u64(self.logical)?;
        w.u64(self.lsn.0)?;
        w.u32(self.crc32c)?;
        w.zeros(4)
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let magic = r.u32()?;
        let block_type = BlockType::from_u16(r.u16()?).map_err(|_| FormatError::BadMagic)?;
        if magic != block_type.magic() {
            return Err(FormatError::BadMagic);
        }
        let version = r.u8()?;
        if version != BLOCK_HEADER_VERSION {
            return Err(FormatError::BadVersion);
        }
        let level = r.u8()?;
        let fs_id_lo = r.u64()?;
        let owner_ino = r.u64()?;
        let owner_gen = r.u32()?;
        r.zeros(4)?;
        let logical = r.u64()?;
        let lsn = Lsn(r.u64()?);
        let crc32c = r.u32()?;
        r.zeros(4)?;
        Ok(Self {
            block_type,
            version,
            level,
            fs_id_lo,
            owner_ino,
            owner_gen,
            logical,
            lsn,
            crc32c,
        })
    }
}

/// Recent writers of a block: up to 4 LSNs from distinct slots (§7.3, §8.4).
/// Zero entries are empty. 32 bytes at the end of every metadata block.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockTrailer {
    pub writers: [Lsn; 4],
}

impl BlockTrailer {
    /// Latest applied LSN for `slot`, or `None` if the slot is not recorded
    /// (replay treats a missing slot as older than any record).
    pub fn lsn_for(&self, slot: u16) -> Option<Lsn> {
        self.writers
            .iter()
            .copied()
            .find(|l| l.0 != 0 && l.slot() == slot)
    }

    /// Record that a change with `lsn` was applied. Replaces the entry for the
    /// same slot, else an empty entry, else the entry with the smallest seq.
    pub fn record(&mut self, lsn: Lsn) {
        let slot = lsn.slot();
        let idx = self
            .writers
            .iter()
            .position(|l| l.0 != 0 && l.slot() == slot)
            .or_else(|| self.writers.iter().position(|l| l.0 == 0))
            .unwrap_or_else(|| {
                let mut best = 0;
                for (i, l) in self.writers.iter().enumerate() {
                    if self.writers.get(best).is_some_and(|b| l.seq() < b.seq()) {
                        best = i;
                    }
                }
                best
            });
        if let Some(e) = self.writers.get_mut(idx)
            && (e.0 == 0 || e.slot() != slot || e.seq() < lsn.seq())
        {
            *e = lsn;
        }
    }
}

impl Fixed for BlockTrailer {
    const SIZE: usize = 32;

    fn encode(&self, w: &mut Writer<'_>) -> Result<(), FormatError> {
        for l in &self.writers {
            w.u64(l.0)?;
        }
        Ok(())
    }

    fn decode(r: &mut Reader<'_>) -> Result<Self, FormatError> {
        let mut writers = [Lsn::ZERO; 4];
        for l in &mut writers {
            *l = Lsn(r.u64()?);
        }
        Ok(Self { writers })
    }
}

/// What a reader expects of a block (§7.3 owner check).
#[derive(Debug, Clone, Copy)]
pub struct Expect {
    pub block_type: BlockType,
    pub fs_id_lo: u64,
    pub owner_ino: u64,
    pub owner_gen: u32,
    pub logical: u64,
}

/// Minimum metadata block: header + trailer.
pub const MIN_META_BLOCK: usize = BlockHeader::SIZE + BlockTrailer::SIZE;

/// Byte range of the payload of a metadata block of length `len`.
pub fn payload_range(len: usize) -> Result<core::ops::Range<usize>, FormatError> {
    if len < MIN_META_BLOCK {
        return Err(FormatError::Truncated);
    }
    Ok(BlockHeader::SIZE..len - BlockTrailer::SIZE)
}

/// Write header and trailer into `block` and seal it with a CRC.
pub fn seal(
    block: &mut [u8],
    hdr: &BlockHeader,
    trailer: &BlockTrailer,
) -> Result<(), FormatError> {
    let len = block.len();
    payload_range(len)?;
    let mut h = *hdr;
    h.crc32c = 0;
    h.to_bytes(block)?;
    let tail = block
        .get_mut(len - BlockTrailer::SIZE..)
        .ok_or(FormatError::Truncated)?;
    trailer.to_bytes(tail)?;
    let crc = crc32c_skip(block, BlockHeader::CRC_OFFSET);
    crate::codec::put_u32(block, BlockHeader::CRC_OFFSET, crc)
}

/// Write header and trailer into `block` without computing its CRC: the
/// caller seals it later with [`reseal`] (a block changed several times
/// is checksummed once).
pub fn put_header(
    block: &mut [u8],
    hdr: &BlockHeader,
    trailer: &BlockTrailer,
) -> Result<(), FormatError> {
    let len = block.len();
    payload_range(len)?;
    let mut h = *hdr;
    h.crc32c = 0;
    h.to_bytes(block)?;
    let tail = block
        .get_mut(len - BlockTrailer::SIZE..)
        .ok_or(FormatError::Truncated)?;
    trailer.to_bytes(tail)
}

/// Who a metadata block belongs to and its version, read from its header
/// without checking anything but the magic (see [`peek`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peek {
    pub block_type: u16,
    pub owner_ino: u64,
    pub owner_gen: u32,
    pub logical: u64,
    /// The block's version (`BlockHeader::lsn`): raised at every commit
    /// that changes it, a Lamport clock over the cluster (§7.9).
    pub lsn: u64,
}

impl Peek {
    /// Same block of the same owner (versions are comparable).
    pub fn same_block(&self, o: &Peek) -> bool {
        self.block_type == o.block_type
            && self.owner_ino == o.owner_ino
            && self.owner_gen == o.owner_gen
            && self.logical == o.logical
    }
}

/// Byte offset of `lsn` in the header.
pub const LSN_OFFSET: usize = 40;

/// The identity and version of a metadata block (its magic must match its
/// type; nothing else is checked), `None` for anything else.
pub fn peek(block: &[u8]) -> Option<Peek> {
    let u16_at = |o: usize| {
        block
            .get(o..o + 2)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_le_bytes)
    };
    let u32_at = |o: usize| {
        block
            .get(o..o + 4)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let u64_at = |o: usize| {
        block
            .get(o..o + 8)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
    };
    let t = u16_at(4)?;
    let bt = BlockType::from_u16(t).ok()?;
    if u32_at(0)? != bt.magic() {
        return None;
    }
    Some(Peek {
        block_type: t,
        owner_ino: u64_at(16)?,
        owner_gen: u32_at(24)?,
        logical: u64_at(32)?,
        lsn: u64_at(LSN_OFFSET)?,
    })
}

/// Whether a block with a header has a CRC that matches.
pub fn crc_ok(block: &[u8]) -> bool {
    block
        .get(BlockHeader::CRC_OFFSET..BlockHeader::CRC_OFFSET + 4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
        .is_some_and(|c| crc32c_skip(block, BlockHeader::CRC_OFFSET) == c)
}

/// Set the version of a block whose header is in place (reseal after).
pub fn set_lsn(block: &mut [u8], lsn: u64) -> Result<(), FormatError> {
    crate::codec::put_u64(block, LSN_OFFSET, lsn)
}

/// Recompute the CRC of a block whose header is in place.
pub fn reseal(block: &mut [u8]) -> Result<(), FormatError> {
    payload_range(block.len())?;
    let crc = crc32c_skip(block, BlockHeader::CRC_OFFSET);
    crate::codec::put_u32(block, BlockHeader::CRC_OFFSET, crc)
}

/// Decode and fully verify a metadata block: magic, version, CRC, and
/// owner/type/position against `expect`.
pub fn open(block: &[u8], expect: &Expect) -> Result<(BlockHeader, BlockTrailer), FormatError> {
    let hdr = BlockHeader::from_bytes(block)?;
    if crc32c_skip(block, BlockHeader::CRC_OFFSET) != hdr.crc32c {
        return Err(FormatError::BadCrc);
    }
    open_trusted(block, expect)
}

/// [`open`] without the CRC check, for a block whose bytes were already
/// verified (or written by us) since they came from disk.
pub fn open_trusted(
    block: &[u8],
    expect: &Expect,
) -> Result<(BlockHeader, BlockTrailer), FormatError> {
    let len = block.len();
    payload_range(len)?;
    let hdr = BlockHeader::from_bytes(block)?;
    if hdr.block_type != expect.block_type
        || hdr.fs_id_lo != expect.fs_id_lo
        || hdr.owner_ino != expect.owner_ino
        || hdr.owner_gen != expect.owner_gen
        || hdr.logical != expect.logical
    {
        return Err(FormatError::WrongOwner);
    }
    let tail = block
        .get(len - BlockTrailer::SIZE..)
        .ok_or(FormatError::Truncated)?;
    let trailer = BlockTrailer::from_bytes(tail)?;
    Ok((hdr, trailer))
}

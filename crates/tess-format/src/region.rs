//! Allocation map segments (§7.7).
//!
//! A region's map is stored as one or more `Alloc` blocks, each covering a
//! contiguous run of physical blocks of one disk (a *segment*). Header
//! `owner_ino` is the pool's alloc map inode, `logical` the block's position
//! in that file.
//!
//! Payload:
//!
//! ```text
//! +0   region u32
//! +4   disk u32            disk index (1-based)
//! +8   first_block u64     first physical block covered
//! +16  n_blocks u32
//! +20  sub_shift u8        log2(subblocks per block)
//! +21  _pad [u8; 3]
//! +24  free_full u32       fully free blocks in this segment
//! +28  _pad u32
//! +32  free_sub u64        free subblocks in this segment
//! +40  bitmap              n_blocks × S bits, 1 = used, LSB first
//! ```
//!
//! The counters are redundant with the bitmap and are verified on decode.

use crate::FormatError;
use crate::codec::{Reader, Writer};

const PHDR: usize = 40;
pub const MIN_SUB_SHIFT: u8 = 5;
pub const MAX_SUB_SHIFT: u8 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SegmentInfo {
    pub region: u32,
    pub disk: u32,
    pub first_block: u64,
    pub n_blocks: u32,
    pub sub_shift: u8,
}

impl SegmentInfo {
    pub fn subs_per_block(&self) -> u32 {
        1u32 << self.sub_shift
    }

    pub fn bitmap_bytes(&self) -> usize {
        (self.n_blocks as usize) << self.sub_shift >> 3
    }

    /// Largest `n_blocks` that fits in a payload of `payload_len` bytes.
    pub fn max_blocks(payload_len: usize, sub_shift: u8) -> u32 {
        let per = (1usize << sub_shift) / 8;
        (payload_len.saturating_sub(PHDR) / per).min(u32::MAX as usize) as u32
    }
}

/// Mutable view over a segment payload.
pub struct Segment<'a> {
    info: SegmentInfo,
    p: &'a mut [u8],
}

/// Read-only view.
pub struct SegmentRef<'a> {
    info: SegmentInfo,
    p: &'a [u8],
}

fn decode_info(p: &[u8]) -> Result<(SegmentInfo, u32, u64), FormatError> {
    let mut r = Reader::new(p);
    let region = r.u32()?;
    let disk = r.u32()?;
    let first_block = r.u64()?;
    let n_blocks = r.u32()?;
    let sub_shift = r.u8()?;
    r.zeros(3)?;
    let free_full = r.u32()?;
    r.zeros(4)?;
    let free_sub = r.u64()?;
    if !(MIN_SUB_SHIFT..=MAX_SUB_SHIFT).contains(&sub_shift) || disk == 0 {
        return Err(FormatError::OutOfRange);
    }
    let info = SegmentInfo {
        region,
        disk,
        first_block,
        n_blocks,
        sub_shift,
    };
    if PHDR + info.bitmap_bytes() > p.len() {
        return Err(FormatError::OutOfRange);
    }
    Ok((info, free_full, free_sub))
}

impl<'a> SegmentRef<'a> {
    /// Decode and verify counters against the bitmap.
    /// Wrap a payload: its header is checked (every accessor is bounds
    /// checked). The bitmap is checked against the counters once, by
    /// [`SegmentRef::check`], when the block is read from disk: counting it
    /// on every access was a fifth of the CPU time of a sequential write.
    pub fn new(p: &'a [u8]) -> Result<Self, FormatError> {
        let (info, _, _) = decode_info(p)?;
        if PHDR + info.bitmap_bytes() > p.len() {
            return Err(FormatError::Truncated);
        }
        Ok(Self { info, p })
    }

    /// Check a payload completely: counters match the bitmap, the bytes
    /// after it are zero.
    pub fn check(p: &'a [u8]) -> Result<(), FormatError> {
        let (info, ff, fs) = decode_info(p)?;
        let s = Self { info, p };
        let (cf, cs) = s.count_free();
        if cf != ff || cs != fs {
            return Err(FormatError::Inconsistent);
        }
        if p.get(PHDR + info.bitmap_bytes()..)
            .is_some_and(|t| t.iter().any(|b| *b != 0))
        {
            return Err(FormatError::NonZeroReserved);
        }
        Ok(())
    }

    pub fn info(&self) -> SegmentInfo {
        self.info
    }

    /// Fully free blocks, from the header counter (checked against the
    /// bitmap when the block was read, kept up to date by every change).
    pub fn free_full(&self) -> u32 {
        decode_info(self.p).map_or(0, |(_, ff, _)| ff)
    }

    fn bitmap(&self) -> &[u8] {
        self.p
            .get(PHDR..PHDR + self.info.bitmap_bytes())
            .unwrap_or(&[])
    }

    /// Bits of block `b` (relative), as a slice of `S/8` bytes.
    pub fn block_bits(&self, b: u32) -> Option<&[u8]> {
        let per = (self.info.subs_per_block() / 8) as usize;
        let off = (b as usize).checked_mul(per)?;
        self.bitmap().get(off..off + per)
    }

    pub fn is_used(&self, b: u32, sub: u32) -> bool {
        self.block_bits(b)
            .and_then(|bits| bits.get((sub / 8) as usize))
            .is_some_and(|byte| byte >> (sub % 8) & 1 == 1)
    }

    /// `(free_full, free_sub)` recomputed from the bitmap.
    pub fn count_free(&self) -> (u32, u64) {
        let per = (self.info.subs_per_block() / 8) as usize;
        let mut ff = 0u32;
        let mut fs = 0u64;
        for chunk in self.bitmap().chunks(per.max(1)) {
            let used: u32 = chunk.iter().map(|b| b.count_ones()).sum();
            fs += u64::from(self.info.subs_per_block() - used);
            if used == 0 {
                ff += 1;
            }
        }
        (ff, fs)
    }
}

impl<'a> Segment<'a> {
    /// Initialize an all-free segment.
    pub fn init(p: &'a mut [u8], info: SegmentInfo) -> Result<Self, FormatError> {
        if !(MIN_SUB_SHIFT..=MAX_SUB_SHIFT).contains(&info.sub_shift) || info.disk == 0 {
            return Err(FormatError::OutOfRange);
        }
        if PHDR + info.bitmap_bytes() > p.len() {
            return Err(FormatError::NoSpace);
        }
        p.fill(0);
        let mut s = Self { info, p };
        s.write_counters(info.n_blocks, u64::from(info.n_blocks) << info.sub_shift)?;
        Ok(s)
    }

    pub fn new(p: &'a mut [u8]) -> Result<Self, FormatError> {
        let info = SegmentRef::new(p)?.info;
        Ok(Self { info, p })
    }

    pub fn as_ref(&self) -> SegmentRef<'_> {
        SegmentRef {
            info: self.info,
            p: self.p,
        }
    }

    fn write_counters(&mut self, ff: u32, fs: u64) -> Result<(), FormatError> {
        let hdr = self.p.get_mut(..PHDR).ok_or(FormatError::Truncated)?;
        let mut w = Writer::new(hdr);
        w.u32(self.info.region)?;
        w.u32(self.info.disk)?;
        w.u64(self.info.first_block)?;
        w.u32(self.info.n_blocks)?;
        w.u8(self.info.sub_shift)?;
        w.zeros(3)?;
        w.u32(ff)?;
        w.zeros(4)?;
        w.u64(fs)
    }

    /// Set (`used = true`) or clear `n` subblocks starting at `(b, sub)`,
    /// within one block. Fails if any bit already has the target value
    /// (catches double allocation / double free) unless `idempotent`, which
    /// replay uses.
    pub fn set_range(
        &mut self,
        b: u32,
        sub: u32,
        n: u32,
        used: bool,
        idempotent: bool,
    ) -> Result<(), FormatError> {
        let s = self.info.subs_per_block();
        if b >= self.info.n_blocks || n == 0 || sub.checked_add(n).is_none_or(|e| e > s) {
            return Err(FormatError::OutOfRange);
        }
        let per = (s / 8) as usize;
        let base = PHDR + b as usize * per;
        let bits = self
            .p
            .get_mut(base..base + per)
            .ok_or(FormatError::Truncated)?;
        if !idempotent {
            for i in sub..sub + n {
                let cur = bits
                    .get((i / 8) as usize)
                    .is_some_and(|x| x >> (i % 8) & 1 == 1);
                if cur == used {
                    return Err(if used {
                        FormatError::Exists
                    } else {
                        FormatError::NotFound
                    });
                }
            }
        }
        let before: u32 = bits.iter().map(|x| x.count_ones()).sum();
        for i in sub..sub + n {
            if let Some(x) = bits.get_mut((i / 8) as usize) {
                if used {
                    *x |= 1 << (i % 8)
                } else {
                    *x &= !(1 << (i % 8))
                }
            }
        }
        let after: u32 = bits.iter().map(|x| x.count_ones()).sum();
        // Incremental counter update (decode re-verifies against the bitmap).
        let (_, ff0, fs0) = decode_info(self.p)?;
        let fs = (fs0 + u64::from(before))
            .checked_sub(u64::from(after))
            .ok_or(FormatError::Inconsistent)?;
        let ff = match (before == 0, after == 0) {
            (true, false) => ff0.checked_sub(1).ok_or(FormatError::Inconsistent)?,
            (false, true) => ff0 + 1,
            _ => ff0,
        };
        self.write_counters(ff, fs)
    }
}

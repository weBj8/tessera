//! Inode allocation map blocks (§7.5).
//!
//! The inode alloc map (inode 13) is split into `InoRegion`s of
//! [`INOS_PER_REGION`] inodes. Region `r` is stored as one `InoAlloc`
//! metadata block at logical block `r` of inode 13, covering inodes
//! `[r × INOS_PER_REGION, (r + 1) × INOS_PER_REGION)`.
//!
//! Payload:
//!
//! ```text
//! +0   region u32
//! +4   _pad u32
//! +8   first_ino u64
//! +16  n_inodes u32
//! +20  n_used u32          inodes not FREE (redundant, verified)
//! +24  states              n_inodes × 2 bits, LSB first
//! ```

use crate::FormatError;
use crate::codec::{Reader, Writer};

pub const INOS_PER_REGION: u32 = 64 * 1024;
const PHDR: usize = 24;

/// Two-bit inode state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InoState {
    Free = 0,
    Used = 1,
    /// Used, with `ILL_*`, `CORRUPT` or `ORPHAN` set on the inode.
    UsedFlagged = 2,
    Reserved = 3,
}

impl InoState {
    fn from_bits(v: u8) -> Self {
        match v & 3 {
            0 => Self::Free,
            1 => Self::Used,
            2 => Self::UsedFlagged,
            _ => Self::Reserved,
        }
    }
}

/// Bytes of payload needed for a region of `n` inodes.
pub fn payload_len(n: u32) -> usize {
    PHDR + (n as usize).div_ceil(4)
}

/// A view over the payload of one inode alloc map block.
pub struct InoMap<'a> {
    p: &'a mut [u8],
    first: u64,
    n: u32,
}

/// Read-only view.
pub struct InoMapRef<'a> {
    p: &'a [u8],
    region: u32,
    first: u64,
    n: u32,
}

fn decode_hdr(p: &[u8]) -> Result<(u32, u64, u32, u32), FormatError> {
    let mut r = Reader::new(p);
    let region = r.u32()?;
    r.zeros(4)?;
    let first = r.u64()?;
    let n = r.u32()?;
    let used = r.u32()?;
    if n == 0 || n > INOS_PER_REGION || payload_len(n) > p.len() || used > n {
        return Err(FormatError::OutOfRange);
    }
    Ok((region, first, n, used))
}

fn get_state(p: &[u8], i: u32) -> InoState {
    let byte = p.get(PHDR + (i / 4) as usize).copied().unwrap_or(0);
    InoState::from_bits(byte >> ((i % 4) * 2))
}

impl<'a> InoMapRef<'a> {
    /// Decode the header only (the block's CRC was checked when it was
    /// read; [`InoMapRef::new`] also checks the used counter). For the
    /// allocation path, which must not scan the whole map every time.
    pub fn open(p: &'a [u8]) -> Result<Self, FormatError> {
        let (region, first, n, _) = decode_hdr(p)?;
        Ok(Self {
            p,
            region,
            first,
            n,
        })
    }

    /// Inodes not free, from the header.
    pub fn n_used(&self) -> u32 {
        crate::codec::get_u32(self.p, 20).unwrap_or(0)
    }

    /// Decode and verify the used counter against the states.
    pub fn new(p: &'a [u8]) -> Result<Self, FormatError> {
        let (region, first, n, used) = decode_hdr(p)?;
        let v = Self {
            p,
            region,
            first,
            n,
        };
        if v.count_used() != used {
            return Err(FormatError::Inconsistent);
        }
        if p.get(payload_len(n)..)
            .is_some_and(|t| t.iter().any(|b| *b != 0))
        {
            return Err(FormatError::NonZeroReserved);
        }
        // Bits past n_inodes in the last state byte must be zero.
        let tail_bits = n % 4;
        if tail_bits != 0 {
            let last = p.get(payload_len(n) - 1).copied().unwrap_or(0);
            if last >> (tail_bits * 2) != 0 {
                return Err(FormatError::NonZeroReserved);
            }
        }
        Ok(v)
    }

    pub fn region(&self) -> u32 {
        self.region
    }

    pub fn first_ino(&self) -> u64 {
        self.first
    }

    pub fn n_inodes(&self) -> u32 {
        self.n
    }

    /// State of inode `ino`, `None` if outside this region.
    pub fn state(&self, ino: u64) -> Option<InoState> {
        let i = ino.checked_sub(self.first)?;
        if i >= u64::from(self.n) {
            return None;
        }
        Some(get_state(self.p, i as u32))
    }

    /// The state bytes (bits past `n_inodes` are zero, so free).
    fn states(&self) -> &[u8] {
        self.p.get(PHDR..payload_len(self.n)).unwrap_or_default()
    }

    pub fn count_used(&self) -> u32 {
        // A state is used when either of its two bits is set: fold each
        // pair into its low bit and count, eight bytes at a time.
        const LOW: u64 = 0x5555_5555_5555_5555;
        let s = self.states();
        let (words, rest) = s.as_chunks::<8>();
        let mut n = 0;
        for w in words {
            let v = u64::from_le_bytes(*w);
            n += ((v | v >> 1) & LOW).count_ones();
        }
        for b in rest {
            n += ((b | b >> 1) & 0x55).count_ones();
        }
        n
    }

    /// First free inode at or after `from` (absolute), if any.
    pub fn find_free(&self, from: u64) -> Option<u64> {
        let start = from.saturating_sub(self.first).min(u64::from(self.n)) as u32;
        let s = self.states();
        let mut i = start;
        while i < self.n {
            // Skip whole bytes whose four states are all used.
            if i.is_multiple_of(4) {
                let b = s.get((i / 4) as usize).copied().unwrap_or(0);
                if (b | b >> 1) & 0x55 == 0x55 {
                    i += 4;
                    continue;
                }
            }
            if get_state(self.p, i) == InoState::Free {
                return Some(self.first + u64::from(i));
            }
            i += 1;
        }
        None
    }

    /// Visit every non-free `(ino, state)` in `[from, first + n)`, 32 inodes
    /// per 64-bit word, returning immediately when `n_used() == 0`.
    pub fn for_each_used(&self, from: u64, mut f: impl FnMut(u64, InoState)) {
        self.for_each_used_until(from, |ino, st| {
            f(ino, st);
            true
        });
    }

    /// Visit non-free `(ino, state)` in `[from, first + n)` in ascending order
    /// until `f` returns `false`, skipping words strictly below `from`.
    pub fn for_each_used_until(&self, from: u64, mut f: impl FnMut(u64, InoState) -> bool) {
        if self.n_used() == 0 {
            return;
        }
        let end = self.first.saturating_add(u64::from(self.n));
        if from >= end {
            return;
        }
        let start_i = from.saturating_sub(self.first) as u32;
        let s = self.states();
        let (words, rest) = s.as_chunks::<8>();
        let start_w = (start_i / 32) as usize;
        for (wi, w) in words.iter().enumerate().skip(start_w) {
            let v = u64::from_le_bytes(*w);
            if v == 0 {
                continue;
            }
            let base_i = (wi as u32) * 32;
            let first_sub = if wi == start_w { start_i % 32 } else { 0 };
            for sub in first_sub..32u32 {
                let i = base_i + sub;
                if i >= self.n {
                    return;
                }
                let bits = ((v >> (sub * 2)) & 3) as u8;
                if bits != 0 && !f(self.first + u64::from(i), InoState::from_bits(bits)) {
                    return;
                }
            }
        }
        let base_i = (words.len() as u32) * 32;
        let start_b = (start_i.saturating_sub(base_i) / 4) as usize;
        for (bi, &b) in rest.iter().enumerate().skip(start_b) {
            if b == 0 {
                continue;
            }
            for sub in 0..4u32 {
                let i = base_i + (bi as u32) * 4 + sub;
                if i >= self.n {
                    return;
                }
                if i < start_i {
                    continue;
                }
                let bits = (b >> (sub * 2)) & 3;
                if bits != 0 && !f(self.first + u64::from(i), InoState::from_bits(bits)) {
                    return;
                }
            }
        }
    }

    /// Visit every `UsedFlagged` inode (`0b10`) at or after `from`, 32 inodes
    /// per 64-bit word, returning immediately when `n_used() == 0`.
    pub fn for_each_flagged(&self, from: u64, mut f: impl FnMut(u64)) {
        self.for_each_flagged_until(from, |ino| {
            f(ino);
            true
        });
    }

    /// Visit `UsedFlagged` inodes (`0b10`) in `[from, first + n)` in ascending
    /// order until `f` returns `false`, skipping words strictly below `from`.
    pub fn for_each_flagged_until(&self, from: u64, mut f: impl FnMut(u64) -> bool) {
        const LOW: u64 = 0x5555_5555_5555_5555;
        if self.n_used() == 0 {
            return;
        }
        let end = self.first.saturating_add(u64::from(self.n));
        if from >= end {
            return;
        }
        let start_i = from.saturating_sub(self.first) as u32;
        let s = self.states();
        let (words, rest) = s.as_chunks::<8>();
        let start_w = (start_i / 32) as usize;
        for (wi, w) in words.iter().enumerate().skip(start_w) {
            let v = u64::from_le_bytes(*w);
            let mut mask = (v >> 1) & !v & LOW;
            if mask == 0 {
                continue;
            }
            if wi == start_w {
                let first_sub = start_i % 32;
                if first_sub != 0 {
                    mask &= !((1u64 << (first_sub * 2)) - 1);
                }
            }
            let base_i = (wi as u32) * 32;
            while mask != 0 {
                let sub = mask.trailing_zeros() / 2;
                mask &= mask - 1;
                let i = base_i + sub;
                if i >= self.n {
                    return;
                }
                if !f(self.first + u64::from(i)) {
                    return;
                }
            }
        }
        let base_i = (words.len() as u32) * 32;
        let start_b = (start_i.saturating_sub(base_i) / 4) as usize;
        for (bi, &b) in rest.iter().enumerate().skip(start_b) {
            if ((b >> 1) & !b & 0x55) == 0 {
                continue;
            }
            for sub in 0..4u32 {
                let i = base_i + (bi as u32) * 4 + sub;
                if i >= self.n {
                    return;
                }
                if i < start_i {
                    continue;
                }
                if ((b >> (sub * 2)) & 3) == InoState::UsedFlagged as u8
                    && !f(self.first + u64::from(i))
                {
                    return;
                }
            }
        }
    }
}

impl<'a> InoMap<'a> {
    /// Initialize an all-free region.
    pub fn init(p: &'a mut [u8], region: u32, first: u64, n: u32) -> Result<Self, FormatError> {
        if n == 0 || n > INOS_PER_REGION {
            return Err(FormatError::OutOfRange);
        }
        if payload_len(n) > p.len() {
            return Err(FormatError::NoSpace);
        }
        p.fill(0);
        let mut w = Writer::new(p);
        w.u32(region)?;
        w.zeros(4)?;
        w.u64(first)?;
        w.u32(n)?;
        w.u32(0)?;
        Ok(Self { p, first, n })
    }

    /// Wrap an existing payload (header checked only, see
    /// [`InoMapRef::open`]: changes keep the counter consistent).
    pub fn new(p: &'a mut [u8]) -> Result<Self, FormatError> {
        let v = InoMapRef::open(p)?;
        let (first, n) = (v.first, v.n);
        Ok(Self { p, first, n })
    }

    pub fn as_ref(&self) -> InoMapRef<'_> {
        let region = crate::codec::get_u32(self.p, 0).unwrap_or(0);
        InoMapRef {
            p: self.p,
            region,
            first: self.first,
            n: self.n,
        }
    }

    /// Change the state of `ino`. Moving FREE→FREE or used→used of a
    /// different kind is allowed; allocating a used inode or freeing a free
    /// one fails (double allocation / double free).
    pub fn set(&mut self, ino: u64, st: InoState) -> Result<(), FormatError> {
        let i = ino
            .checked_sub(self.first)
            .filter(|i| *i < u64::from(self.n))
            .ok_or(FormatError::OutOfRange)? as u32;
        let cur = get_state(self.p, i);
        let was_free = cur == InoState::Free;
        let now_free = st == InoState::Free;
        if was_free == now_free && (was_free || cur == st) {
            return Err(if now_free {
                FormatError::NotFound
            } else {
                FormatError::Exists
            });
        }
        let off = PHDR + (i / 4) as usize;
        let shift = (i % 4) * 2;
        let b = self.p.get_mut(off).ok_or(FormatError::Truncated)?;
        *b = (*b & !(3 << shift)) | ((st as u8) << shift);
        let used = crate::codec::get_u32(self.p, 20)?;
        let used = match (was_free, now_free) {
            (true, false) => used + 1,
            (false, true) => used.checked_sub(1).ok_or(FormatError::Inconsistent)?,
            _ => used,
        };
        crate::codec::put_u32(self.p, 20, used)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn alloc_free_counts() {
        let mut buf = [0u8; 4096];
        let mut m = InoMap::init(&mut buf, 1, 65536, 1000).unwrap();
        assert_eq!(m.as_ref().find_free(0), Some(65536));
        m.set(65536, InoState::Used).unwrap();
        m.set(65537, InoState::Reserved).unwrap();
        assert_eq!(m.set(65536, InoState::Used), Err(FormatError::Exists));
        assert_eq!(m.as_ref().find_free(65536), Some(65538));
        m.set(65536, InoState::UsedFlagged).unwrap();
        m.set(65536, InoState::Free).unwrap();
        assert_eq!(m.set(65536, InoState::Free), Err(FormatError::NotFound));
        assert!(m.set(66536, InoState::Used).is_err());
        let r = InoMapRef::new(&buf).unwrap();
        assert_eq!(r.count_used(), 1);
        assert_eq!(r.state(65537), Some(InoState::Reserved));
        assert_eq!(r.state(1), None);
        // Corrupt the counter.
        buf[20] = 7;
        assert!(InoMapRef::new(&buf).is_err());
    }

    #[test]
    fn for_each_used_and_flagged() {
        let mut buf = [0u8; 4096];
        let mut m = InoMap::init(&mut buf, 2, 131072, 135).unwrap();
        let mut cnt = 0usize;
        m.as_ref().for_each_used(0, |_, _| cnt += 1);
        assert_eq!(cnt, 0);

        // Cross word boundaries (0, 31, 32, 63, 64) and tail bytes (128, 134).
        let picks = [
            (131072, InoState::Used),
            (131072 + 31, InoState::UsedFlagged),
            (131072 + 32, InoState::Reserved),
            (131072 + 63, InoState::Used),
            (131072 + 64, InoState::UsedFlagged),
            (131072 + 128, InoState::UsedFlagged),
            (131072 + 134, InoState::Used),
        ];
        for (ino, st) in picks {
            m.set(ino, st).unwrap();
        }
        let r = InoMapRef::new(&buf).unwrap();
        let mut used = [(0u64, InoState::Free); 16];
        let mut n = 0usize;
        r.for_each_used(0, |ino, st| {
            used[n] = (ino, st);
            n += 1;
        });
        assert_eq!(&used[..n], &picks);

        n = 0;
        r.for_each_used(131072 + 63, |ino, st| {
            used[n] = (ino, st);
            n += 1;
        });
        assert_eq!(&used[..n], &picks[3..]);

        let mut flagged = [0u64; 8];
        n = 0;
        r.for_each_flagged(0, |ino| {
            flagged[n] = ino;
            n += 1;
        });
        assert_eq!(&flagged[..n], &[131072 + 31, 131072 + 64, 131072 + 128]);

        n = 0;
        r.for_each_flagged(131072 + 64, |ino| {
            flagged[n] = ino;
            n += 1;
        });
        assert_eq!(&flagged[..n], &[131072 + 64, 131072 + 128]);

        // Bounded early-stop scans starting mid-word, in tail bytes, and past end.
        n = 0;
        r.for_each_used_until(131072 + 31, |ino, st| {
            used[n] = (ino, st);
            n += 1;
            n < 3
        });
        assert_eq!(&used[..n], &picks[1..4]);

        n = 0;
        r.for_each_used_until(131072 + 129, |ino, st| {
            used[n] = (ino, st);
            n += 1;
            true
        });
        assert_eq!(&used[..n], &picks[6..]);

        n = 0;
        r.for_each_used_until(131072 + 135, |ino, st| {
            used[n] = (ino, st);
            n += 1;
            true
        });
        assert_eq!(n, 0);

        n = 0;
        r.for_each_flagged_until(131072 + 31, |ino| {
            flagged[n] = ino;
            n += 1;
            n < 2
        });
        assert_eq!(&flagged[..n], &[131072 + 31, 131072 + 64]);

        n = 0;
        r.for_each_flagged_until(131072 + 128, |ino| {
            flagged[n] = ino;
            n += 1;
            true
        });
        assert_eq!(&flagged[..n], &[131072 + 128]);
    }
}

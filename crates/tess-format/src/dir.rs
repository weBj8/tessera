//! Directory blocks and name hashing (§7.8).
//!
//! Payload layout of a `Dir` block (header `level` = bucket depth):
//!
//! ```text
//! +0   count: u16        number of live entries
//! +2   heap: u16         payload offset where the entry heap starts (grows down)
//! +4   _pad: u32
//! +8   slots[count]: u16 payload offsets of entries, sorted by (key, coll)
//! ...  free space
//! heap..end              entries, 8-byte aligned
//! ```
//!
//! Entry: `ino u64, hash u64, igen u32, coll u16, ftype u8, name_len u8, name`,
//! padded to 8 bytes.
//!
//! Ordering and cookies: `key = hash >> 18` (46 bits). `coll` is the smallest
//! index unused among entries with the same key, so `(key, coll)` is unique
//! in the directory and is the readdir cookie. Buckets are selected by the
//! *top* `d` bits of the hash, so all names sharing a key always live in the
//! same bucket (depth ≤ 46), and walking buckets in prefix order yields a
//! global `(key, coll)` order that is stable across splits.

use crate::FormatError;
use crate::codec::{Reader, Writer};

pub const MAX_NAME: usize = 255;
const PHDR: usize = 8;
const EHDR: usize = 24;

/// File type stored in directory entries (`DT_*` values).
pub mod ftype {
    pub const UNKNOWN: u8 = 0;
    pub const FIFO: u8 = 1;
    pub const CHR: u8 = 2;
    pub const DIR: u8 = 4;
    pub const BLK: u8 = 6;
    pub const REG: u8 = 8;
    pub const LNK: u8 = 10;
    pub const SOCK: u8 = 12;
}

/// SipHash-1-3 keyed with the FS `hash_salt` (§7.8).
pub fn name_hash(salt: &[u8; 16], name: &[u8]) -> u64 {
    let mut k = [0u8; 8];
    k.copy_from_slice(salt.get(..8).unwrap_or(&[0; 8]));
    let k0 = u64::from_le_bytes(k);
    k.copy_from_slice(salt.get(8..).unwrap_or(&[0; 8]));
    let k1 = u64::from_le_bytes(k);
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;
    let round = |v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64| {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13) ^ *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16) ^ *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21) ^ *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17) ^ *v2;
        *v2 = v2.rotate_left(32);
    };
    let (chunks, rem) = name.as_chunks::<8>();
    for c in chunks {
        let m = u64::from_le_bytes(*c);
        v3 ^= m;
        round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }
    let mut last = [0u8; 8];
    if let Some(d) = last.get_mut(..rem.len()) {
        d.copy_from_slice(rem);
    }
    last[7] = name.len() as u8;
    let m = u64::from_le_bytes(last);
    v3 ^= m;
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= m;
    v2 ^= 0xff;
    for _ in 0..3 {
        round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

pub const KEY_SHIFT: u32 = 18;
/// Maximum bucket depth: buckets never split names that share a key.
pub const MAX_DEPTH: u8 = 64 - KEY_SHIFT as u8;

/// Sort key of a hash.
pub fn key(hash: u64) -> u64 {
    hash >> KEY_SHIFT
}

/// Bucket prefix of `hash` at depth `d`: its top `d` bits.
pub fn bucket(hash: u64, depth: u8) -> u64 {
    if depth == 0 {
        0
    } else {
        hash >> (64 - u32::from(depth.min(MAX_DEPTH)))
    }
}

/// Logical directory block holding `hash` at depth `d` (§7.8): the bucket
/// prefix bit-reversed, so a split of block `b` at depth `d` creates block
/// `b + 2^d`.
pub fn bucket_block(hash: u64, depth: u8) -> u64 {
    let d = u32::from(depth.min(MAX_DEPTH));
    if d == 0 {
        0
    } else {
        (hash.reverse_bits()) & ((1u64 << d) - 1)
    }
}

/// Bit of the hash that decides the side of a split at `depth`.
pub fn split_bit(hash: u64, depth: u8) -> bool {
    hash >> (63 - u32::from(depth.min(63))) & 1 == 1
}

/// readdir cookie (§7.8): `(key, coll)` + 3, at most 62 bits. Cookies 0..=2
/// are reserved for "start", "." and "..".
pub fn cookie(hash: u64, coll: u16) -> u64 {
    ((key(hash) << 16) | u64::from(coll)) + 3
}

/// Inverse of [`cookie`]: `(key, coll)` to resume from.
pub fn cookie_pos(c: u64) -> Option<(u64, u16)> {
    let v = c.checked_sub(3)?;
    Some((v >> 16, (v & 0xffff) as u16))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry<'a> {
    pub ino: u64,
    pub hash: u64,
    pub igen: u32,
    pub coll: u16,
    pub ftype: u8,
    pub name: &'a [u8],
}

fn entry_size(name_len: usize) -> usize {
    (EHDR + name_len + 7) & !7
}

fn rd16(p: &[u8], off: usize) -> Result<u16, FormatError> {
    let s = p.get(off..off + 2).ok_or(FormatError::Truncated)?;
    let mut a = [0u8; 2];
    a.copy_from_slice(s);
    Ok(u16::from_le_bytes(a))
}

fn wr16(p: &mut [u8], off: usize, v: u16) -> Result<(), FormatError> {
    p.get_mut(off..off + 2)
        .ok_or(FormatError::Truncated)?
        .copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// A view over the payload of one directory block.
pub struct DirBlock<'a> {
    p: &'a mut [u8],
}

/// Read-only view.
pub struct DirBlockRef<'a> {
    p: &'a [u8],
}

impl<'a> DirBlockRef<'a> {
    /// Wrap and structurally validate a payload.
    /// Wrap a payload: its header is checked. Every accessor is bounds
    /// checked; the entries themselves are checked once, by
    /// [`DirBlockRef::check`], when the block is read from disk (checking
    /// them on every access made a lookup cost a decode of every entry).
    pub fn new(p: &'a [u8]) -> Result<Self, FormatError> {
        let v = Self { p };
        v.check_header()?;
        Ok(v)
    }

    /// Check a payload completely: header, slots, order of the entries
    /// and that they do not overlap.
    pub fn check(p: &'a [u8]) -> Result<(), FormatError> {
        Self { p }.validate()
    }

    fn check_header(&self) -> Result<(), FormatError> {
        if self.p.len() < PHDR || self.p.len() > usize::from(u16::MAX) + 1 {
            return Err(FormatError::OutOfRange);
        }
        let heap = self.heap();
        if heap < PHDR + 2 * self.count() || heap > self.p.len() || !heap.is_multiple_of(8) {
            return Err(FormatError::Inconsistent);
        }
        Ok(())
    }

    pub fn count(&self) -> usize {
        rd16(self.p, 0).map(usize::from).unwrap_or(0)
    }

    fn heap(&self) -> usize {
        rd16(self.p, 2).map(usize::from).unwrap_or(0)
    }

    fn validate(&self) -> Result<(), FormatError> {
        self.check_header()?;
        let n = self.count();
        let heap = self.heap();
        let mut prev: Option<(u64, u16)> = None;
        let mut used = 0usize;
        for i in 0..n {
            let e = self.entry(i)?;
            let off = usize::from(rd16(self.p, PHDR + 2 * i)?);
            if off < heap || off % 8 != 0 {
                return Err(FormatError::Inconsistent);
            }
            let k = (key(e.hash), e.coll);
            if prev.is_some_and(|p| p >= k) {
                return Err(FormatError::Inconsistent);
            }
            prev = Some(k);
            used += entry_size(e.name.len());
        }
        // Entries may not overlap: their total size fits in the heap.
        if used > self.p.len() - heap {
            return Err(FormatError::Inconsistent);
        }
        Ok(())
    }

    /// Entry at slot `i` (bounds-checked decode).
    pub fn entry(&self, i: usize) -> Result<Entry<'a>, FormatError> {
        if i >= self.count() {
            return Err(FormatError::OutOfRange);
        }
        let off = usize::from(rd16(self.p, PHDR + 2 * i)?);
        let mut r = Reader::new(self.p.get(off..).ok_or(FormatError::Truncated)?);
        let ino = r.u64()?;
        let hash = r.u64()?;
        let igen = r.u32()?;
        let coll = r.u16()?;
        let ftype = r.u8()?;
        let len = usize::from(r.u8()?);
        if len == 0 {
            return Err(FormatError::Inconsistent);
        }
        let name = r.take(len)?;
        Ok(Entry {
            ino,
            hash,
            igen,
            coll,
            ftype,
            name,
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = Result<Entry<'a>, FormatError>> + '_ {
        (0..self.count()).map(move |i| self.entry(i))
    }

    /// Find `name` with `hash`. Returns slot index.
    pub fn find(&self, hash: u64, name: &[u8]) -> Result<Option<usize>, FormatError> {
        let start = self.lower_bound(key(hash), 0)?;
        for i in start..self.count() {
            let e = self.entry(i)?;
            if key(e.hash) != key(hash) {
                break;
            }
            if e.hash == hash && e.name == name {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }

    /// First slot with `(key, coll) >= (k, coll)`.
    pub fn lower_bound(&self, k: u64, coll: u16) -> Result<usize, FormatError> {
        let (mut lo, mut hi) = (0, self.count());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let e = self.entry(mid)?;
            if (key(e.hash), e.coll) < (k, coll) {
                lo = mid + 1
            } else {
                hi = mid
            }
        }
        Ok(lo)
    }

    /// Bytes of the entries (not their slots), from each slot's name
    /// length only: no entry is decoded (a remove's merge check and a
    /// full block's insert did, for every entry).
    fn entry_bytes(&self) -> usize {
        (0..self.count())
            .filter_map(|i| {
                let off = usize::from(rd16(self.p, PHDR + 2 * i).ok()?);
                let nl = usize::from(*self.p.get(off + EHDR - 1)?);
                Some(entry_size(nl))
            })
            .sum()
    }

    /// Bytes the entries and their slots take (what a merge must fit).
    pub fn used_bytes(&self) -> usize {
        PHDR + 2 * self.count() + self.entry_bytes()
    }

    /// Bytes still available for entries (after compaction).
    pub fn free_bytes(&self) -> usize {
        self.p
            .len()
            .saturating_sub(PHDR + 2 * self.count() + self.entry_bytes())
    }
}

impl<'a> DirBlock<'a> {
    /// Initialize an empty directory payload.
    pub fn init(p: &'a mut [u8]) -> Result<Self, FormatError> {
        if p.len() < PHDR || p.len() > usize::from(u16::MAX) + 1 {
            return Err(FormatError::OutOfRange);
        }
        p.fill(0);
        let heap = p.len() & !7;
        wr16(p, 2, heap as u16)?;
        Ok(Self { p })
    }

    /// Wrap an existing payload after validating it.
    pub fn new(p: &'a mut [u8]) -> Result<Self, FormatError> {
        DirBlockRef::new(p)?;
        Ok(Self { p })
    }

    pub fn as_ref(&self) -> DirBlockRef<'_> {
        DirBlockRef { p: self.p }
    }

    /// Whether an entry with `name_len` fits (possibly after compaction).
    pub fn fits(&self, name_len: usize) -> bool {
        let v = self.as_ref();
        let need = entry_size(name_len) + 2;
        // The gap between slots and heap is enough without compaction;
        // else count every entry (free space after compaction).
        v.heap().saturating_sub(PHDR + 2 * v.count()) >= need || v.free_bytes() >= need
    }

    /// Insert a new name. Fails with `Exists` or `NoSpace`.
    /// Returns the assigned collision index.
    pub fn insert(
        &mut self,
        ino: u64,
        igen: u32,
        hash: u64,
        ftype: u8,
        name: &[u8],
    ) -> Result<u16, FormatError> {
        let v = self.as_ref();
        if v.find(hash, name)?.is_some() {
            return Err(FormatError::Exists);
        }
        // Smallest collision index not used by this key (slots are sorted).
        let first = v.lower_bound(key(hash), 0)?;
        let mut coll: u16 = 0;
        let mut pos = first;
        while pos < v.count() {
            let e = v.entry(pos)?;
            if key(e.hash) != key(hash) || e.coll != coll {
                break;
            }
            coll = coll.checked_add(1).ok_or(FormatError::NoSpace)?;
            pos += 1;
        }
        self.insert_raw(ino, igen, hash, coll, ftype, name)?;
        Ok(coll)
    }

    /// Insert with an explicit collision index (used by split and replay so
    /// that `(hash, coll)` and therefore readdir cookies never change).
    pub fn insert_raw(
        &mut self,
        ino: u64,
        igen: u32,
        hash: u64,
        coll: u16,
        ftype: u8,
        name: &[u8],
    ) -> Result<(), FormatError> {
        if name.is_empty() || name.len() > MAX_NAME {
            return Err(FormatError::OutOfRange);
        }
        let v = self.as_ref();
        let pos = v.lower_bound(key(hash), coll)?;
        if pos < v.count() {
            let e = v.entry(pos)?;
            if (key(e.hash), e.coll) == (key(hash), coll) {
                return Err(FormatError::Exists);
            }
        }
        let n = v.count();
        let esz = entry_size(name.len());
        if !self.fits(name.len()) {
            return Err(FormatError::NoSpace);
        }
        if self.as_ref().heap() < PHDR + 2 * (n + 1) + esz {
            self.compact()?;
        }
        let heap = self.as_ref().heap() - esz;
        {
            let dst = self
                .p
                .get_mut(heap..heap + esz)
                .ok_or(FormatError::Truncated)?;
            dst.fill(0);
            let mut w = Writer::new(dst);
            w.u64(ino)?;
            w.u64(hash)?;
            w.u32(igen)?;
            w.u16(coll)?;
            w.u8(ftype)?;
            w.u8(name.len() as u8)?;
            w.bytes(name)?;
        }
        let s = PHDR + 2 * pos;
        self.p.copy_within(s..PHDR + 2 * n, s + 2);
        wr16(self.p, s, heap as u16)?;
        wr16(self.p, 0, (n + 1) as u16)?;
        wr16(self.p, 2, heap as u16)?;
        Ok(())
    }

    /// Remove `name`. Returns the removed entry's `(ino, igen)`.
    pub fn remove(&mut self, hash: u64, name: &[u8]) -> Result<(u64, u32), FormatError> {
        let v = self.as_ref();
        let i = v.find(hash, name)?.ok_or(FormatError::NotFound)?;
        let e = v.entry(i)?;
        let out = (e.ino, e.igen);
        let n = v.count();
        let s = PHDR + 2 * i;
        self.p.copy_within(s + 2..PHDR + 2 * n, s);
        wr16(self.p, PHDR + 2 * (n - 1), 0)?;
        wr16(self.p, 0, (n - 1) as u16)?;
        Ok(out)
    }

    /// Rewrite the heap without holes, in place and without a scratch
    /// buffer (kernel stacks are small). The slots are sorted by offset,
    /// largest first, and the entries moved toward the end of the block in
    /// that order, so every move goes to an address at or above its source
    /// and never overwrites an unmoved entry; then the slots are sorted
    /// back into key order. O(n log n): a scan of every slot for each entry
    /// made compacting a full 64 KiB block cost about a million slot reads.
    pub fn compact(&mut self) -> Result<(), FormatError> {
        let n = self.as_ref().count();
        let end = PHDR + 2 * n;
        let off_of = |s: &[u8; 2]| usize::from(u16::from_le_bytes(*s));
        {
            let (slots, _) = self
                .p
                .get_mut(PHDR..end)
                .ok_or(FormatError::Truncated)?
                .as_chunks_mut::<2>();
            slots.sort_unstable_by_key(|s| core::cmp::Reverse(off_of(s)));
        }
        let mut heap = self.p.len() & !7;
        for i in 0..n {
            let off = usize::from(rd16(self.p, PHDR + 2 * i)?);
            let nl = usize::from(*self.p.get(off + 23).ok_or(FormatError::Truncated)?);
            let esz = entry_size(nl);
            heap = heap.checked_sub(esz).ok_or(FormatError::Inconsistent)?;
            if heap < off || heap < end || off + esz > self.p.len() {
                return Err(FormatError::Inconsistent);
            }
            self.p.copy_within(off..off + esz, heap);
            wr16(self.p, PHDR + 2 * i, heap as u16)?;
        }
        {
            let (head, rest) = self.p.split_at_mut(end);
            let (slots, _) = head
                .get_mut(PHDR..)
                .ok_or(FormatError::Truncated)?
                .as_chunks_mut::<2>();
            // Every entry now lies in `rest`, checked by the moves above.
            let order = |s: &[u8; 2]| {
                let o = off_of(s).saturating_sub(end);
                let h = rest
                    .get(o + 8..o + 16)
                    .and_then(|b| <[u8; 8]>::try_from(b).ok())
                    .map_or(0, u64::from_le_bytes);
                let c = rest
                    .get(o + 20..o + 22)
                    .and_then(|b| <[u8; 2]>::try_from(b).ok())
                    .map_or(0, u16::from_le_bytes);
                (key(h), c)
            };
            slots.sort_unstable_by_key(order);
        }
        wr16(self.p, 2, heap as u16)
    }

    /// Merge: copy every entry of `src` (the buddy bucket) into this block,
    /// keeping `(hash, coll)`. Fails with `NoSpace` (this block unchanged
    /// only if checked first with [`DirBlockRef::used_bytes`]).
    pub fn merge_from(&mut self, src: &DirBlockRef<'_>) -> Result<usize, FormatError> {
        let mut n = 0;
        for i in 0..src.count() {
            let e = src.entry(i)?;
            self.insert_raw(e.ino, e.igen, e.hash, e.coll, e.ftype, e.name)?;
            n += 1;
        }
        Ok(n)
    }

    /// Split: move every entry whose [`split_bit`] at `depth` is set into `dst`
    /// (freshly initialized). Afterwards both blocks have depth `depth + 1`;
    /// the caller updates both headers.
    pub fn split_into(&mut self, dst: &mut DirBlock<'_>, depth: u8) -> Result<usize, FormatError> {
        if depth >= MAX_DEPTH {
            return Err(FormatError::OutOfRange);
        }
        // One pass: an entry that moves is appended to `dst` (in key
        // order, so at the end of its slots), one that stays has its slot
        // moved down over those that left. (Removing each moved entry by
        // name searched and shifted the slots once per entry.)
        let n = self.as_ref().count();
        let mut kept = 0;
        for i in 0..n {
            let moves = {
                let e = self.as_ref().entry(i)?;
                if split_bit(e.hash, depth) {
                    dst.insert_raw(e.ino, e.igen, e.hash, e.coll, e.ftype, e.name)?;
                    true
                } else {
                    false
                }
            };
            if !moves {
                if kept != i {
                    let s = rd16(self.p, PHDR + 2 * i)?;
                    wr16(self.p, PHDR + 2 * kept, s)?;
                }
                kept += 1;
            }
        }
        for i in kept..n {
            wr16(self.p, PHDR + 2 * i, 0)?;
        }
        wr16(self.p, 0, kept as u16)?;
        Ok(n - kept)
    }
}

/// Read-only view over packed inline directory entries in an inode record tail
/// (`INLINE_DATA` on `S_IFDIR`, §7.5, §7.8).
///
/// Entries are stored contiguously in `p[..d.size]` (no 8-byte padding, no slot
/// array), sorted strictly by `(key(hash), coll)` with the same collision index
/// assignment and readdir cookies as [`DirBlock`].
pub struct InlineDirRef<'a> {
    p: &'a [u8],
}

impl<'a> InlineDirRef<'a> {
    pub fn new(p: &'a [u8]) -> Result<Self, FormatError> {
        let v = Self { p };
        v.validate()?;
        Ok(v)
    }

    fn decode_at(p: &'a [u8], off: usize) -> Result<(Entry<'a>, usize), FormatError> {
        let s = p.get(off..).ok_or(FormatError::Truncated)?;
        if s.len() < EHDR {
            return Err(FormatError::Inconsistent);
        }
        let mut r = Reader::new(s);
        let ino = r.u64()?;
        let hash = r.u64()?;
        let igen = r.u32()?;
        let coll = r.u16()?;
        let ftype = r.u8()?;
        let len = usize::from(r.u8()?);
        if len == 0 || len > MAX_NAME {
            return Err(FormatError::Inconsistent);
        }
        let name = r.take(len)?;
        Ok((
            Entry {
                ino,
                hash,
                igen,
                coll,
                ftype,
                name,
            },
            off + EHDR + len,
        ))
    }

    pub fn validate(&self) -> Result<(), FormatError> {
        let mut off = 0usize;
        let mut prev: Option<(u64, u16)> = None;
        while off < self.p.len() {
            let (e, next) = Self::decode_at(self.p, off)?;
            let k = (key(e.hash), e.coll);
            if prev.is_some_and(|p| p >= k) {
                return Err(FormatError::Inconsistent);
            }
            prev = Some(k);
            off = next;
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.p.is_empty()
    }

    /// Decode the entry at `off` (`0` for the start), returning `(entry, next_off)`.
    pub fn next_at(&self, off: usize) -> Result<Option<(Entry<'a>, usize)>, FormatError> {
        if off >= self.p.len() {
            return Ok(None);
        }
        Self::decode_at(self.p, off).map(Some)
    }

    pub fn find(&self, hash: u64, name: &[u8]) -> Result<Option<Entry<'a>>, FormatError> {
        let target_k = key(hash);
        let mut off = 0usize;
        while let Some((e, next)) = self.next_at(off)? {
            let ek = key(e.hash);
            if ek > target_k {
                break;
            }
            if ek == target_k && e.hash == hash && e.name == name {
                return Ok(Some(e));
            }
            off = next;
        }
        Ok(None)
    }

    /// Spill all inline entries into freshly initialized `DirBlock` payload `pl`,
    /// preserving `(hash, coll)` cookies.
    pub fn spill_into_block(&self, pl: &mut [u8]) -> Result<(), FormatError> {
        let mut blk = DirBlock::init(pl)?;
        let mut off = 0usize;
        while let Some((e, next)) = self.next_at(off)? {
            blk.insert_raw(e.ino, e.igen, e.hash, e.coll, e.ftype, e.name)?;
            off = next;
        }
        Ok(())
    }
}

/// In-place mutator for packed inline directory entries in an inode record tail.
pub struct InlineDir;

impl InlineDir {
    /// Insert `(ino, igen, hash, ftype, name)` into `tail[..cap]` where
    /// `tail[..used]` holds valid packed entries. Returns `Ok(None)` when the
    /// new entry does not fit in `cap` (caller spills to logical block 0).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_in_place(
        tail: &mut [u8],
        used: usize,
        cap: usize,
        ino: u64,
        igen: u32,
        hash: u64,
        ftype: u8,
        name: &[u8],
    ) -> Result<Option<(u16, usize)>, FormatError> {
        if name.is_empty() || name.len() > MAX_NAME || cap > tail.len() || used > cap {
            return Err(FormatError::OutOfRange);
        }
        let target_k = key(hash);
        let mut coll: u16 = 0;
        let mut ins_off: Option<usize> = None;
        {
            let v = InlineDirRef::new(tail.get(..used).ok_or(FormatError::Truncated)?)?;
            let mut off = 0usize;
            while let Some((e, next)) = v.next_at(off)? {
                if e.hash == hash && e.name == name {
                    return Err(FormatError::Exists);
                }
                let ek = key(e.hash);
                if ins_off.is_none() {
                    if ek < target_k {
                        // keep scanning
                    } else if ek == target_k && e.coll == coll {
                        coll = coll.checked_add(1).ok_or(FormatError::NoSpace)?;
                    } else {
                        ins_off = Some(off);
                    }
                }
                off = next;
            }
        }
        let esz = EHDR + name.len();
        if used + esz > cap {
            return Ok(None);
        }
        let pos = ins_off.unwrap_or(used);
        let area = tail.get_mut(..cap).ok_or(FormatError::Truncated)?;
        area.copy_within(pos..used, pos + esz);
        {
            let dst = area.get_mut(pos..pos + esz).ok_or(FormatError::Truncated)?;
            let mut w = Writer::new(dst);
            w.u64(ino)?;
            w.u64(hash)?;
            w.u32(igen)?;
            w.u16(coll)?;
            w.u8(ftype)?;
            w.u8(name.len() as u8)?;
            w.bytes(name)?;
        }
        Ok(Some((coll, used + esz)))
    }

    /// Remove `(hash, name)` from `tail[..used]` (inside `tail[..cap]`),
    /// returning `(removed_ino, removed_igen, new_used)`.
    pub fn remove_in_place(
        tail: &mut [u8],
        used: usize,
        cap: usize,
        hash: u64,
        name: &[u8],
    ) -> Result<(u64, u32, usize), FormatError> {
        if cap > tail.len() || used > cap {
            return Err(FormatError::OutOfRange);
        }
        let mut found: Option<(usize, usize, u64, u32)> = None;
        {
            let v = InlineDirRef::new(tail.get(..used).ok_or(FormatError::Truncated)?)?;
            let target_k = key(hash);
            let mut off = 0usize;
            while let Some((e, next)) = v.next_at(off)? {
                let ek = key(e.hash);
                if ek > target_k {
                    break;
                }
                if ek == target_k && e.hash == hash && e.name == name {
                    found = Some((off, next, e.ino, e.igen));
                    break;
                }
                off = next;
            }
        }
        let Some((off, next, ino, igen)) = found else {
            return Err(FormatError::NotFound);
        };
        let esz = next - off;
        let new_used = used - esz;
        let area = tail.get_mut(..cap).ok_or(FormatError::Truncated)?;
        area.copy_within(next..used, off);
        area.get_mut(new_used..used)
            .ok_or(FormatError::Truncated)?
            .fill(0);
        Ok((ino, igen, new_used))
    }

    /// Pack all entries of `blk` into `dst` (length = inline capacity),
    /// preserving `(hash, coll)`. Returns `Ok(None)` when they do not fit.
    pub fn pack_from_block(
        blk: &DirBlockRef<'_>,
        dst: &mut [u8],
    ) -> Result<Option<usize>, FormatError> {
        let n = blk.count();
        let mut total = 0usize;
        for i in 0..n {
            let e = blk.entry(i)?;
            total += EHDR + e.name.len();
            if total > dst.len() {
                return Ok(None);
            }
        }
        dst.fill(0);
        let mut w = Writer::new(dst.get_mut(..total).ok_or(FormatError::Truncated)?);
        for i in 0..n {
            let e = blk.entry(i)?;
            w.u64(e.ino)?;
            w.u64(e.hash)?;
            w.u32(e.igen)?;
            w.u16(e.coll)?;
            w.u8(e.ftype)?;
            w.u8(e.name.len() as u8)?;
            w.bytes(e.name)?;
        }
        Ok(Some(total))
    }
}

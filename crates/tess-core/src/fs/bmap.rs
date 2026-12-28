//! Block maps: logical block → [`BlockPtr`] through the inode tail and
//! indirect blocks (§7.5).
//!
//! An inode with `levels = L` has tail pointers that each cover
//! `per_ind^L` logical blocks; indirect blocks of level `l` hold `per_ind`
//! pointers to blocks of level `l − 1` (level 0 = data). Growing past the
//! capacity adds a level on top: the old tail pointers move into a new
//! indirect block referenced by tail pointer 0, so existing indirect
//! blocks keep their positions. Indirect block headers record their level
//! and `logical = first covered block | level << 56`.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use tess_format::Fixed;
use tess_format::addr::{BlockPtr, DiskAddr, ptr_flags};
use tess_format::block::BlockType;
use tess_format::inode::{self, MAX_LEVELS, ptr_path, ptrs_per_ind, tail_ptr_count};

use super::{Ctx, FsError, ind_ptrs};

/// Result of a mapping lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapped {
    /// The first copy (`ptr.addr[0]`).
    pub addr: DiskAddr,
    /// The block's pointer: every copy (§12).
    pub ptr: BlockPtr,
    /// The block was allocated by this lookup and holds no data yet.
    pub new: bool,
    /// Preallocated and never written (`fallocate`): reads see zeroes.
    pub unwritten: bool,
}

/// What `bmap` does with a hole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Create {
    /// Report the hole.
    No,
    /// Allocate a data block and queue it for zeroing.
    Data,
    /// A data block the caller writes as a whole (writeback of a full
    /// block): allocated flagged unwritten, without zeroing; the caller
    /// clears the flag once its write is done ([`super::Fs::written`]),
    /// so a crash in between leaves zeroes, never stale contents.
    Whole,
    /// Allocate a block the caller writes as a whole metadata unit.
    Meta,
    /// Allocate a data block without zeroing or marking unwritten: the
    /// caller writes the whole block from a logged write-cache piece (§8.6).
    Piece,
    /// Preallocate (`fallocate`): allocate a data block flagged
    /// unwritten, without zeroing it. Reads see zeroes until the first
    /// write ([`Create::Data`]) zeroes it and clears the flag.
    Unwritten,
    /// Put this pointer into the hole (a block moved within its file:
    /// collapse and insert range). Fails with `Corrupt` if not a hole.
    Place(BlockPtr),
}

/// What a metadata repair pass does to each metadata block (§12.7,
/// §18.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetaFix {
    /// Rewrite the copies on this disk (0: none) from another copy, add
    /// missing copies, free extra ones.
    Repair(u32),
    /// Move every copy off this disk (emptied or lost).
    MoveOff(u32),
}

/// Indirect-block path resolved from an inode without keeping `DiskInode` live.
struct BmapPath {
    path: [usize; 5],
    n: usize,
    levels: u8,
    xattr_len: u16,
    gen_: u32,
}

/// Where the pointer to a block lives.
#[derive(Clone, Copy)]
enum Parent {
    Tail(usize),
    Ind {
        addr: BlockPtr,
        level: u8,
        first: u64,
        slot: usize,
    },
}

pub(crate) fn ind_logical(first: u64, level: u8) -> u64 {
    first | (u64::from(level) << 56)
}

fn span(per: u64, level: u8) -> Option<u64> {
    (0..level).try_fold(1u64, |s, _| s.checked_mul(per))
}

/// References of a window of [`Ctx::block_refs_from`] and where the next
/// starts.
type RefsPage = (Vec<(DiskAddr, u16, u8)>, Option<u64>);

/// A window of [`Ctx::block_refs_from`].
struct RefsWin {
    from: u64,
    /// Indirect blocks it may still read.
    budget: u32,
    /// Where the next window starts.
    next: Option<u64>,
    /// A block it needs was not cached (its read is queued).
    missing: bool,
}

/// Blocks of a window of [`Ctx::replica_ptrs`] (logical block, pointer)
/// and where the next window starts.
type ReplicaPtrs = (Vec<(u64, BlockPtr)>, Option<u64>);

/// Level marker of [`Ctx::block_refs`] entries naming a block with two
/// copies in one failure group (§12.2).
pub(crate) const SAME_FG: u8 = u8::MAX;

impl<L: crate::sync::LockBackend> Ctx<'_, L> {
    fn per_ind(&self) -> usize {
        ptrs_per_ind(self.geo.block_size())
    }

    /// Logical blocks the block map of `d` can address: every tail pointer
    /// over `MAX_LEVELS` levels, at most `i64::MAX` bytes (§7.5).
    pub(crate) fn max_blocks(&self, d: &inode::DiskInode) -> u64 {
        let bs = if d.mode & tess_format::inode::mode::S_IFMT == tess_format::inode::mode::S_IFREG {
            self.geo.data_block_size()
        } else {
            self.geo.block_size() as u64
        };
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len) as u64;
        span(self.per_ind() as u64, MAX_LEVELS)
            .and_then(|s| s.checked_mul(tail))
            .unwrap_or(u64::MAX)
            .min(i64::MAX as u64 / bs)
    }

    /// System subblocks (`2 KiB` units) for a regular-file tail fragment of
    /// `bytes` (`1..=data_block_size`, §7.6): `2 KiB` granularity up to
    /// `64 KiB`, then multiples of `data_sub_size` up to `data_block_size`.
    pub(crate) fn tail_want_nsub(&self, bytes: u64) -> u16 {
        let dbs = self.geo.data_block_size();
        let full = self.geo.data_block_sys_subs();
        if bytes >= dbs {
            return full;
        }
        let sys_bs = self.geo.block_size() as u64;
        let sub = self.geo.sub_size();
        if bytes <= sys_bs {
            return (bytes.div_ceil(sub) as u16).clamp(1, self.geo.subs_per_block() as u16);
        }
        let dsub = self.geo.data_sub_size().max(sys_bs);
        let rounded = bytes.div_ceil(dsub) * dsub;
        ((rounded / sub) as u16).clamp(self.geo.subs_per_block() as u16, full)
    }

    fn ind_expect(&self, ino: u64, gen_: u32, level: u8, first: u64) -> tess_format::block::Expect {
        self.expect(BlockType::Ind, ino, gen_, ind_logical(first, level))
    }

    fn set_ptr(&mut self, ino: u64, gen_: u32, at: Parent, p: &BlockPtr) -> Result<(), FsError> {
        if ino == super::geo::sysino::INODE_FILE {
            self.ifile_changed = true;
            self.cache.ifile_clear();
        }
        match at {
            Parent::Tail(i) => self.set_tail_ptr(ino, i, p),
            Parent::Ind {
                addr,
                level,
                first,
                slot,
            } => {
                let exp = self.ind_expect(ino, gen_, level, first);
                self.block_mut(&addr, &exp, |pl| {
                    let off = slot * BlockPtr::SIZE;
                    p.to_bytes(
                        pl.get_mut(off..off + BlockPtr::SIZE)
                            .ok_or(FsError::Corrupt)?,
                    )?;
                    Ok(())
                })
            }
        }
    }

    /// Allocate an indirect block of `level` covering from `first`.
    #[inline(never)]
    fn new_ind(
        &mut self,
        ino: u64,
        gen_: u32,
        level: u8,
        first: u64,
        init: &[BlockPtr],
    ) -> Result<BlockPtr, FsError> {
        let a = self.alloc_meta_ptr()?;
        let exp = self.ind_expect(ino, gen_, level, first);
        self.new_block(&a, &exp, level, |pl| {
            for (i, p) in init.iter().enumerate() {
                let off = i * BlockPtr::SIZE;
                p.to_bytes(
                    pl.get_mut(off..off + BlockPtr::SIZE)
                        .ok_or(FsError::Corrupt)?,
                )?;
            }
            Ok(())
        })?;
        Ok(a)
    }

    /// Add one indirection level on top of the tree.
    #[inline(never)]
    fn add_level(&mut self, ino: u64) -> Result<(), FsError> {
        let mut d = self.inode(ino)?;
        if d.levels >= MAX_LEVELS {
            return Err(FsError::TooBig);
        }
        let n = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let rec = self.rec(ino)?;
        let mut old = Vec::new();
        for i in 0..n {
            old.push(inode::tail_ptr(rec, d.xattr_len, i)?);
        }
        let level = d.levels + 1;
        let a = self.new_ind(ino, d.generation, level, 0, &old)?;
        d.levels = level;
        d.nsub += u64::from(self.geo.subs_per_block());
        self.put_inode(ino, &d)?;
        self.set_tail_ptr(ino, 0, &a)?;
        for i in 1..n {
            self.set_tail_ptr(ino, i, &BlockPtr::NULL)?;
        }
        Ok(())
    }

    /// Make every block on the path to `logical` of `ino` private
    /// (§16.1): shared indirect blocks, and with `leaf` the block itself,
    /// are copied to new blocks and the shared ones released to the newest
    /// snapshot. Nothing to do without a snapshot.
    pub(crate) fn cow_path(&mut self, ino: u64, logical: u64, leaf: bool) -> Result<(), FsError> {
        if !self.geo.snap_any() || !super::snap::snapped(ino) {
            return Ok(());
        }
        let per = self.per_ind();
        let d = self.inode(ino)?;
        if d.flags & inode::iflags::INLINE_DATA != 0 {
            return Ok(());
        }
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let Some((path, n)) = ptr_path(logical, d.levels, tail, per) else {
            return Ok(());
        };
        let top = *path.first().ok_or(FsError::Corrupt)?;
        let rec = self.rec(ino)?;
        let mut ptr = inode::tail_ptr(rec, d.xattr_len, top)?;
        let mut at = Parent::Tail(top);
        let s = |l: u8| span(per as u64, l).ok_or(FsError::TooBig);
        let mut first = top as u64 * s(d.levels)?;
        for depth in 1..n {
            if ptr.is_hole() {
                return Ok(());
            }
            let level = d.levels - (depth as u8 - 1);
            if self.shared(ino, &ptr)? {
                ptr = self.cow_ind(ino, d.generation, at, &ptr, level, first)?;
            }
            let slot = *path.get(depth).ok_or(FsError::Corrupt)?;
            let exp = self.ind_expect(ino, d.generation, level, first);
            let pl = self.block(&ptr, &exp)?;
            let off = slot * BlockPtr::SIZE;
            let child =
                BlockPtr::from_bytes(pl.get(off..off + BlockPtr::SIZE).ok_or(FsError::Corrupt)?)?;
            at = Parent::Ind {
                addr: ptr,
                level,
                first,
                slot,
            };
            first += slot as u64 * s(level - 1)?;
            ptr = child;
        }
        if leaf && self.shared(ino, &ptr)? {
            self.cow_leaf(ino, &d, at, &ptr, logical)?;
        }
        Ok(())
    }

    /// Copy shared indirect block `p` (of `level`, covering from `first`)
    /// to a new block and point `at` at it; returns the new pointer.
    #[inline(never)]
    fn cow_ind(
        &mut self,
        ino: u64,
        gen_: u32,
        at: Parent,
        p: &BlockPtr,
        level: u8,
        first: u64,
    ) -> Result<BlockPtr, FsError> {
        let exp = self.ind_expect(ino, gen_, level, first);
        let payload = self.block(p, &exp)?.to_vec();
        let a = self.alloc_meta_ptr()?;
        self.new_block(&a, &exp, level, |pl| {
            pl.get_mut(..payload.len())
                .ok_or(FsError::Corrupt)?
                .copy_from_slice(&payload);
            Ok(())
        })?;
        let mut np = a;
        np.birth = self.geo.snap_epoch;
        self.set_ptr(ino, gen_, at, &np)?;
        self.release_ptr(ino, p)?;
        Ok(np)
    }

    /// Copy shared block `p` (logical `logical` of `ino`) to a new block
    /// and point `at` at it: a directory block is copied in the
    /// transaction, file data by the embedder ([`super::IoReq::Copy`])
    /// before anything is written into the new block.
    #[inline(never)]
    fn cow_leaf(
        &mut self,
        ino: u64,
        d: &tess_format::inode::DiskInode,
        at: Parent,
        p: &BlockPtr,
        logical: u64,
    ) -> Result<(), FsError> {
        let mut np = *p;
        if d.is_dir() {
            let exp = self.expect(BlockType::Dir, ino, d.generation, logical);
            let (level, pl) = self.block_level(p, &exp)?;
            let payload = pl.to_vec();
            let a = self.alloc_meta_ptr()?;
            self.new_block(&a, &exp, level, |pl| {
                pl.get_mut(..payload.len())
                    .ok_or(FsError::Corrupt)?
                    .copy_from_slice(&payload);
                Ok(())
            })?;
            np.addr = a.addr;
        } else {
            let d_val = *d;
            let (q, n) = self.alloc_file_data_sub(ino, &d_val, logical, p.nsub)?;
            if q.replicas().count() < usize::from(n) {
                self.tx.x().short.push(ino);
            }
            // Preallocated blocks hold nothing to copy.
            if p.flags & ptr_flags::UNWRITTEN == 0 {
                let len = u64::from(p.nsub) * self.geo.sub_size();
                let ((from, from_alt), (to, alt)) = (self.locs(p)?, self.locs(&q)?);
                self.tx.copy.push(super::cache::Copy {
                    from,
                    from_alt,
                    to,
                    alt,
                    len,
                    spare: false,
                });
                self.tx.x().owners.push((to, ino, logical));
            }
            np.addr = q.addr;
            np.nsub = q.nsub;
        }
        // The new block's copies are all written fresh; drop any stale data checksum
        // because the caller is about to overwrite this private copy.
        np.flags &= !(ptr_flags::STALE_MASK | ptr_flags::HAS_CSUM);
        np.birth = self.geo.snap_epoch;
        self.set_ptr(ino, d.generation, at, &np)?;
        self.release_ptr(ino, p)
    }

    /// Copy inline bytes out of a regular file and clear `INLINE_DATA` on disk
    /// (spilling large inline xattrs if needed) without keeping `DiskInode` locals
    /// across block allocation.
    #[inline(never)]
    pub(crate) fn clear_inline_file(
        &mut self,
        ino: u64,
    ) -> Result<Option<(Vec<u8>, u64)>, FsError> {
        let (inline_bytes, saved_size, spill_xattr) = {
            let d = self.inode(ino)?;
            if d.flags & inode::iflags::INLINE_DATA == 0
                || d.mode & tess_format::inode::mode::S_IFMT != tess_format::inode::mode::S_IFREG
            {
                return Ok(None);
            }
            let inline_bytes = inode::inline_data(self.rec(ino)?, &d)?.to_vec();
            let spill_xattr =
                d.xattr_len > 0 && tail_ptr_count(self.geo.inode_size, d.xattr_len) < 2;
            (inline_bytes, d.size, spill_xattr)
        };
        let xlist = if spill_xattr {
            Some(self.xattrs(ino)?.1)
        } else {
            None
        };
        let ctime = {
            let mut d_tmp = self.inode(ino)?;
            let cap = inode::inline_capacity(self.geo.inode_size, d_tmp.xattr_len);
            d_tmp.flags &= !inode::iflags::INLINE_DATA;
            if spill_xattr {
                d_tmp.size = 0;
            }
            d_tmp.levels = 0;
            self.put_inode(ino, &d_tmp)?;
            let rec = self.rec_mut(ino)?;
            let tail = inode::tail_mut(rec)?;
            tail.get_mut(..cap).ok_or(FsError::Corrupt)?.fill(0);
            inode::reseal_record(rec)?;
            d_tmp.ctime
        };
        if let Some(xlist) = xlist {
            self.put_xattrs(ino, &xlist, ctime)?;
        }
        Ok(Some((inline_bytes, saved_size)))
    }

    /// Promote a regular file from `INLINE_DATA` to block-mapped (§7.5):
    /// spills large inline xattrs if the tail lacks 2 pointer slots, allocates
    /// `first_nsub` subblocks at logical block 0 with the existing inline bytes
    /// (when `d.size > 0`), and clears `INLINE_DATA`.
    #[inline(never)]
    pub(crate) fn promote_inline(&mut self, ino: u64, first_nsub: u16) -> Result<(), FsError> {
        let Some((inline_bytes, saved_size)) = self.clear_inline_file(ino)? else {
            return Ok(());
        };
        let mut d2 = self.inode(ino)?;
        d2.size = saved_size;
        if inline_bytes.is_empty() {
            return self.put_inode(ino, &d2);
        }
        let full = self.geo.data_block_sys_subs();
        let min_nsub = self.tail_want_nsub(saved_size.max(1));
        let nsub = first_nsub.max(min_nsub).min(full);
        let (p, n) = self.alloc_file_data_sub(ino, &d2, 0, nsub)?;
        if p.replicas().count() < usize::from(n) {
            self.tx.x().short.push(ino);
        }
        let total = usize::from(nsub) * (self.geo.sub_size() as usize);
        let mut buf = alloc::vec![0u8; total];
        buf.get_mut(..inline_bytes.len())
            .ok_or(FsError::Corrupt)?
            .copy_from_slice(&inline_bytes);
        let (loc, alt) = self.locs(&p)?;
        self.tx.data.push((loc, alt, buf));
        d2 = self.inode(ino)?;
        d2.size = saved_size;
        d2.nsub += u64::from(nsub);
        self.put_inode(ino, &d2)?;
        self.set_tail_ptr(ino, 0, &p)
    }

    /// Grow an existing subblock fragment `ptr` (`ptr.nsub < want_nsub`) at
    /// `logical` of `ino` to `want_nsub` subblocks: in place when unshared and
    /// trailing subblocks are free on every replica, else relocated.
    /// Returns `(new_ptr, added_nsub)` so the caller updates `nsub` after this
    /// frame pops.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn grow_data_ptr(
        &mut self,
        ino: u64,
        at: Parent,
        ptr: &BlockPtr,
        logical: u64,
        want_nsub: u16,
        create: Create,
    ) -> Result<(BlockPtr, u16), FsError> {
        let d = self.inode(ino)?;
        let old_nsub = ptr.nsub;
        let delta = want_nsub - old_nsub;
        let was_unwritten = ptr.flags & ptr_flags::UNWRITTEN != 0;
        if create == Create::Whole || was_unwritten {
            let (mut q, n) = self.alloc_file_data_sub(ino, &d, logical, want_nsub)?;
            if q.replicas().count() < usize::from(n) {
                self.tx.x().short.push(ino);
            }
            q.flags |= ptr_flags::UNWRITTEN;
            self.release_ptr(ino, ptr)?;
            self.set_ptr(ino, d.generation, at, &q)?;
            return Ok((q, delta));
        }
        let sub = self.geo.sub_size();
        let old_bytes = u64::from(old_nsub) * sub;
        let new_bytes = u64::from(want_nsub) * sub;
        let can_in_place = !self.shared(ino, ptr)?
            && ptr.flags & ptr_flags::STALE_MASK == 0
            && self.copies_on_down(ptr) == 0;
        if can_in_place {
            let multi = ptr.replicas().count() > 1;
            let sp = multi.then(|| self.savepoint());
            let mut all_ok = true;
            for (_, a) in ptr.replicas() {
                if !self.try_grow_sub_in_place(*a, old_nsub, want_nsub)? {
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                let mut np = *ptr;
                np.nsub = want_nsub;
                if create != Create::Piece {
                    let (loc, alt) = self.locs(&np)?;
                    let zloc = super::cache::Loc::new(loc.disk, loc.off + old_bytes);
                    self.tx
                        .zero
                        .push((zloc, alt.shifted(old_bytes), new_bytes - old_bytes));
                    self.tx.x().owners.push((zloc, ino, logical));
                }
                self.set_ptr(ino, d.generation, at, &np)?;
                return Ok((np, delta));
            }
            if let Some(sp) = sp {
                self.rollback(sp);
            }
        }
        let (q, n) = self.alloc_file_data_sub(ino, &d, logical, want_nsub)?;
        if q.replicas().count() < usize::from(n) {
            self.tx.x().short.push(ino);
        }
        if ptr.flags & ptr_flags::UNWRITTEN == 0 {
            let ((from, from_alt), (to, alt)) = (self.locs(ptr)?, self.locs(&q)?);
            self.tx.copy.push(super::cache::Copy {
                from,
                from_alt,
                to,
                alt,
                len: old_bytes,
                spare: false,
            });
            self.tx.x().owners.push((to, ino, logical));
        }
        if create != Create::Piece {
            let (to, alt) = self.locs(&q)?;
            let zloc = super::cache::Loc::new(to.disk, to.off + old_bytes);
            self.tx
                .zero
                .push((zloc, alt.shifted(old_bytes), new_bytes - old_bytes));
            self.tx.x().owners.push((zloc, ino, logical));
        }
        self.release_ptr(ino, ptr)?;
        self.set_ptr(ino, d.generation, at, &q)?;
        Ok((q, delta))
    }

    /// Prepare `ino` for mapping `logical` (`promote_inline`, `cow_path`, and
    /// target subblock count); `None` when an inline file is read without allocation.
    /// May downgrade a subblock `Create::Whole` to `Create::Data` when the block
    /// is not a tail fragment covered by `need_bytes`.
    #[inline(never)]
    fn bmap_prepare(
        &mut self,
        ino: u64,
        logical: u64,
        create: &mut Create,
        need_bytes: u32,
    ) -> Result<Option<u16>, FsError> {
        let alloc = *create != Create::No;
        let dbs = self.geo.data_block_size();
        let d_sub = self.geo.data_block_sys_subs();
        let s_sub = self.geo.subs_per_block() as u16;
        let tail_whole = *create == Create::Whole && need_bytes > 0 && u64::from(need_bytes) < dbs;
        if tail_whole && !self.has_subblocks {
            *create = Create::Data;
        }
        let mut is_reg = false;
        if ino >= super::geo::sysino::FIRST_USER {
            let d0 = self.inode(ino)?;
            is_reg =
                d0.mode & tess_format::inode::mode::S_IFMT == tess_format::inode::mode::S_IFREG;
            if !is_reg && *create == Create::Whole && need_bytes > 0 && u64::from(need_bytes) < dbs
            {
                *create = Create::Data;
            }
            if d0.flags & inode::iflags::INLINE_DATA != 0 {
                if !alloc {
                    return Ok(None);
                }
                if is_reg {
                    if *create == Create::Whole
                        && need_bytes > 0
                        && u64::from(need_bytes) < dbs
                        && self.has_subblocks
                    {
                        if logical == 0 && d0.size <= u64::from(need_bytes) {
                            if let Some((_, saved_size)) = self.clear_inline_file(ino)? {
                                let mut d2 = self.inode(ino)?;
                                d2.size = saved_size;
                                self.put_inode(ino, &d2)?;
                            }
                        } else {
                            *create = Create::Data;
                            let bytes = u64::from(need_bytes.max(1)).max(d0.size);
                            let want0 = if logical > 0 {
                                d_sub
                            } else {
                                self.tail_want_nsub(bytes)
                            };
                            self.promote_inline(ino, want0)?;
                        }
                    } else {
                        let want0 = if logical > 0
                            || !self.has_subblocks
                            || *create != Create::Data
                            || u64::from(need_bytes) >= dbs
                        {
                            d_sub
                        } else {
                            let bytes = u64::from(need_bytes.max(1)).max(d0.size);
                            self.tail_want_nsub(bytes)
                        };
                        self.promote_inline(ino, want0)?;
                    }
                }
            }
        }
        if alloc {
            // Writes go to private blocks (§16.1).
            self.cow_path(
                ino,
                logical,
                matches!(
                    *create,
                    Create::Data | Create::Meta | Create::Whole | Create::Piece
                ),
            )?;
        }
        if !is_reg {
            return Ok(Some(s_sub));
        }
        let want_nsub = if *create == Create::Whole
            && need_bytes > 0
            && u64::from(need_bytes) < dbs
            && self.has_subblocks
        {
            let d_cur = self.inode(ino)?;
            let is_tail = d_cur.size <= (logical + 1).saturating_mul(dbs)
                && self.next_mapped(ino, logical + 1)?.is_none();
            let cur_in_blk = if d_cur.size > logical.saturating_mul(dbs) {
                (d_cur.size - logical * dbs).min(dbs)
            } else {
                0
            };
            if is_tail && cur_in_blk <= u64::from(need_bytes) {
                self.tail_want_nsub(u64::from(need_bytes).max(1))
            } else {
                *create = Create::Data;
                if !is_tail {
                    d_sub
                } else {
                    self.tail_want_nsub(u64::from(need_bytes.max(1)).max(cur_in_blk))
                }
            }
        } else if !alloc
            || !self.has_subblocks
            || !matches!(*create, Create::Data | Create::Piece)
            || u64::from(need_bytes) >= dbs
        {
            d_sub
        } else {
            let d_cur = self.inode(ino)?;
            if d_cur.size > (logical + 1).saturating_mul(dbs)
                || self.next_mapped(ino, logical + 1)?.is_some()
            {
                d_sub
            } else {
                let cur_in_blk = if d_cur.size > logical.saturating_mul(dbs) {
                    (d_cur.size - logical * dbs).min(dbs)
                } else {
                    0
                };
                let bytes = u64::from(need_bytes.max(1)).max(cur_in_blk);
                self.tail_want_nsub(bytes)
            }
        };
        Ok(Some(want_nsub))
    }

    /// Release the whole shared subtree at `p` (of `level`) without
    /// changing it (the snapshot still reads it); returns the data blocks.
    fn release_tree(
        &mut self,
        ino: u64,
        gen_: u32,
        p: &BlockPtr,
        level: u8,
        first: u64,
    ) -> Result<u64, FsError> {
        let mut n = 0;
        if level > 0 {
            let per = self.per_ind();
            let child_span = span(per as u64, level - 1).ok_or(FsError::TooBig)?;
            let exp = self.ind_expect(ino, gen_, level, first);
            let children = ind_ptrs(self.block(p, &exp)?, per)?;
            for (j, c) in children.iter().enumerate() {
                if !c.is_hole() {
                    n +=
                        self.release_tree(ino, gen_, c, level - 1, first + j as u64 * child_span)?;
                }
            }
        } else {
            n = 1;
        }
        self.release_ptr(ino, p)?;
        self.add_nsub_count(ino, p.nsub, false)?;
        Ok(n)
    }

    /// Map `logical` of `ino` for a whole-block caller.
    pub fn bmap(
        &mut self,
        ino: u64,
        logical: u64,
        create: Create,
    ) -> Result<Option<Mapped>, FsError> {
        let bs = self.geo.data_block_size() as u32;
        self.bmap_bytes(ino, logical, create, bs)
    }

    /// Compute the indirect path for `logical` of `ino`, growing `levels` when
    /// `alloc` is true, without keeping `DiskInode` live during the tree walk.
    #[inline(never)]
    fn bmap_path(
        &mut self,
        ino: u64,
        logical: u64,
        alloc: bool,
    ) -> Result<Option<BmapPath>, FsError> {
        let per = self.per_ind();
        loop {
            let (levels, xattr_len, gen_) = {
                let d = self.inode(ino)?;
                (d.levels, d.xattr_len, d.generation)
            };
            let tail = tail_ptr_count(self.geo.inode_size, xattr_len);
            match ptr_path(logical, levels, tail, per) {
                Some((path, n)) => {
                    return Ok(Some(BmapPath {
                        path,
                        n,
                        levels,
                        xattr_len,
                        gen_,
                    }));
                }
                None if alloc => self.add_level(ino)?,
                None => return Ok(None),
            }
        }
    }

    /// Walk indirect levels `1..bp.n` starting from tail pointer `ptr`.
    #[inline(never)]
    fn bmap_walk_indirect(
        &mut self,
        ino: u64,
        bp: &BmapPath,
        alloc: bool,
        mut ptr: BlockPtr,
        mut at: Parent,
    ) -> Result<Option<(Parent, BlockPtr)>, FsError> {
        let per = self.per_ind();
        let top = *bp.path.first().ok_or(FsError::Corrupt)?;
        let s = |l: u8| span(per as u64, l).ok_or(FsError::TooBig);
        let mut first = top as u64 * s(bp.levels)?;
        for depth in 1..bp.n {
            let level = bp.levels - (depth as u8 - 1);
            if ptr.is_hole() {
                if !alloc {
                    return Ok(None);
                }
                ptr = self.new_ind(ino, bp.gen_, level, first, &[])?;
                self.set_ptr(ino, bp.gen_, at, &ptr)?;
                self.add_nsub(ino, true)?;
            }
            let slot = *bp.path.get(depth).ok_or(FsError::Corrupt)?;
            let exp = self.ind_expect(ino, bp.gen_, level, first);
            let pl = self.block(&ptr, &exp)?;
            let off = slot * BlockPtr::SIZE;
            let child =
                BlockPtr::from_bytes(pl.get(off..off + BlockPtr::SIZE).ok_or(FsError::Corrupt)?)?;
            at = Parent::Ind {
                addr: ptr,
                level,
                first,
                slot,
            };
            first += slot as u64 * s(level - 1)?;
            ptr = child;
        }
        Ok(Some((at, ptr)))
    }

    /// Walk `ino`'s pointer tree to the leaf slot of `logical`, allocating
    /// missing indirect blocks when `alloc` is true.
    #[inline(never)]
    fn bmap_walk(
        &mut self,
        ino: u64,
        logical: u64,
        alloc: bool,
    ) -> Result<Option<(u32, Parent, BlockPtr)>, FsError> {
        let Some(bp) = self.bmap_path(ino, logical, alloc)? else {
            return Ok(None);
        };
        let top = *bp.path.first().ok_or(FsError::Corrupt)?;
        let ptr = inode::tail_ptr(self.rec(ino)?, bp.xattr_len, top)?;
        let at = Parent::Tail(top);
        if bp.n <= 1 {
            return Ok(Some((bp.gen_, at, ptr)));
        }
        let Some((at, ptr)) = self.bmap_walk_indirect(ino, &bp, alloc, ptr, at)? else {
            return Ok(None);
        };
        Ok(Some((bp.gen_, at, ptr)))
    }

    /// Handle a non-hole leaf pointer when `create != Create::No`, returning
    /// `(mapped, added_nsub)` so `add_nsub_count` runs after this frame pops.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn bmap_existing_leaf(
        &mut self,
        ino: u64,
        gen_: u32,
        at: Parent,
        mut ptr: BlockPtr,
        logical: u64,
        want_nsub: u16,
        create: Create,
    ) -> Result<(Mapped, u16), FsError> {
        let mut added_nsub = 0u16;
        if ptr.nsub < want_nsub && create != Create::Meta {
            let (q, delta) = self.grow_data_ptr(ino, at, &ptr, logical, want_nsub, create)?;
            ptr = q;
            added_nsub = delta;
        }
        // Written now: copies on down disks miss it and go stale
        // (§12.7), in the same transaction, so readers and the repair
        // know before the write is made.
        if matches!(create, Create::Data | Create::Whole | Create::Piece)
            && ino >= super::geo::sysino::FIRST_USER
        {
            let mut ptr_dirty = false;
            // Clear any stored data CRC32C in the journal before an in-place
            // overwrite of an already-written block (§7.6).
            if ptr.flags & ptr_flags::UNWRITTEN == 0 && ptr.flags & ptr_flags::HAS_CSUM != 0 {
                ptr.clear_data_csum();
                self.tx.x().commit_first = true;
                ptr_dirty = true;
            }
            let miss = self.copies_on_down(&ptr) & !ptr.flags & ptr_flags::STALE_MASK;
            if miss != 0
                && ptr
                    .replicas()
                    .any(|(i, _)| miss & (1 << i) == 0 && !ptr.is_stale(i))
            {
                ptr.flags |= miss;
                ptr_dirty = true;
                // On the missed-update list of the down disks (§12.4).
                let x = self.tx.x();
                x.short.push(ino);
                x.marked_stale = true;
            }
            if ptr_dirty {
                self.set_ptr(ino, gen_, at, &ptr)?;
            }
        }
        let unwritten = ptr.flags & ptr_flags::UNWRITTEN != 0;
        if unwritten && create == Create::Whole && ptr.nsub <= want_nsub {
            // Stays unwritten until the caller's write is done.
            return Ok((
                Mapped {
                    addr: ptr.addr[0],
                    ptr,
                    new: false,
                    unwritten: true,
                },
                added_nsub,
            ));
        }
        if unwritten && matches!(create, Create::Data | Create::Meta | Create::Whole) {
            // First write into a preallocated block: it becomes a
            // fresh one (zeroed, then written by the caller).
            if matches!(create, Create::Data | Create::Whole) {
                self.zero_data(ino, logical, &ptr)?;
            }
            ptr.flags &= !ptr_flags::UNWRITTEN;
            self.set_ptr(ino, gen_, at, &ptr)?;
            return Ok((
                Mapped {
                    addr: ptr.addr[0],
                    ptr,
                    new: true,
                    unwritten: false,
                },
                added_nsub,
            ));
        }
        Ok((
            Mapped {
                addr: ptr.addr[0],
                ptr,
                new: false,
                unwritten,
            },
            added_nsub,
        ))
    }

    /// Allocate and install a new leaf block at `at` without updating `nsub`,
    /// so [`Self::bmap_bytes`] charges quota after this frame pops.
    #[inline(never)]
    fn bmap_alloc_leaf(
        &mut self,
        ino: u64,
        gen_: u32,
        at: Parent,
        logical: u64,
        want_nsub: u16,
        create: Create,
    ) -> Result<BlockPtr, FsError> {
        let mut p = match create {
            // System files (the inode file, quota files) are metadata;
            // journal files use independent `log_copies` (§8).
            _ if create == Create::Meta || ino < super::geo::sysino::FIRST_USER => {
                if (super::geo::sysino::JOURNAL_BASE..super::geo::sysino::ALLOC_MAP).contains(&ino)
                {
                    self.alloc_log_ptr()?
                } else {
                    self.alloc_meta_ptr()?
                }
            }
            _ => {
                let d = self.inode(ino)?;
                let (p, n) = self.alloc_file_data_sub(ino, &d, logical, want_nsub)?;
                if p.replicas().count() < usize::from(n) {
                    self.tx.x().short.push(ino);
                }
                p
            }
        };
        match create {
            Create::Data => self.zero_data(ino, logical, &p)?,
            Create::Unwritten | Create::Whole => p.flags |= ptr_flags::UNWRITTEN,
            Create::Meta | Create::Piece | Create::No | Create::Place(_) => {}
        }
        self.set_ptr(ino, gen_, at, &p)?;
        Ok(p)
    }

    /// Map `logical` of `ino` needing `need_bytes` (`1..=block_size`) inside
    /// that block. Unless `create` is [`Create::No`], holes (and missing
    /// indirect blocks) are allocated, using tight 2 KiB subblock fragments
    /// (`1..=S-1`) for the tail block of a regular file when `has_subblocks`
    /// is active (§10.2).
    #[inline(never)]
    pub fn bmap_bytes(
        &mut self,
        ino: u64,
        logical: u64,
        mut create: Create,
        need_bytes: u32,
    ) -> Result<Option<Mapped>, FsError> {
        let alloc = create != Create::No;
        let want_nsub = if !alloc && ino < super::geo::sysino::FIRST_USER {
            self.geo.subs_per_block() as u16
        } else {
            let Some(w) = self.bmap_prepare(ino, logical, &mut create, need_bytes)? else {
                return Ok(None);
            };
            w
        };
        let Some((gen_, at, ptr)) = self.bmap_walk(ino, logical, alloc)? else {
            return Ok(None);
        };
        if let Create::Place(given) = create {
            if !ptr.is_hole() {
                return Err(FsError::Corrupt);
            }
            self.set_ptr(ino, gen_, at, &given)?;
            self.add_nsub_count(ino, given.nsub, true)?;
            return Ok(Some(Mapped {
                addr: given.addr[0],
                ptr: given,
                new: false,
                unwritten: given.flags & ptr_flags::UNWRITTEN != 0,
            }));
        }
        if !ptr.is_hole() {
            if !alloc {
                return Ok(Some(Mapped {
                    addr: ptr.addr[0],
                    ptr,
                    new: false,
                    unwritten: ptr.flags & ptr_flags::UNWRITTEN != 0,
                }));
            }
            let (mapped, added_nsub) =
                self.bmap_existing_leaf(ino, gen_, at, ptr, logical, want_nsub, create)?;
            if added_nsub != 0 {
                self.add_nsub_count(ino, added_nsub, true)?;
            }
            return Ok(Some(mapped));
        }
        if !alloc {
            return Ok(None);
        }
        let p = self.bmap_alloc_leaf(ino, gen_, at, logical, want_nsub, create)?;
        self.add_nsub_count(ino, p.nsub, true)?;
        Ok(Some(Mapped {
            addr: p.addr[0],
            ptr: p,
            new: create != Create::Unwritten,
            unwritten: matches!(create, Create::Unwritten | Create::Whole),
        }))
    }

    /// Data block `logical` of `ino` (pointer `p`) is about to be written
    /// in place: clear any stored data CRC32C (§7.6) and mark copies on down
    /// disks stale (§12.7). Returns the pointer as it is after.
    pub(crate) fn write_ptr(
        &mut self,
        ino: u64,
        logical: u64,
        p: &BlockPtr,
    ) -> Result<BlockPtr, FsError> {
        if ino < super::geo::sysino::FIRST_USER {
            return Ok(*p);
        }
        let clear_csum = p.flags & ptr_flags::HAS_CSUM != 0;
        let mut miss = self.copies_on_down(p) & !p.flags & ptr_flags::STALE_MASK;
        if miss != 0
            && !p
                .replicas()
                .any(|(i, _)| miss & (1 << i) == 0 && !p.is_stale(i))
        {
            // Some copy must stay fresh to take the write.
            miss = 0;
        }
        if miss == 0 && !clear_csum {
            return Ok(*p);
        }
        if clear_csum {
            self.tx.x().commit_first = true;
        }
        if miss != 0 {
            // On the missed-update list of the down disks (§12.4).
            let x = self.tx.x();
            x.short.push(ino);
            x.marked_stale = true;
        }
        Ok(self
            .remap(ino, logical, |q| {
                let mut n = *q;
                if clear_csum {
                    n.clear_data_csum();
                }
                n.flags |= miss;
                Ok(n)
            })?
            .map_or(*p, |_| {
                let mut n = *p;
                if clear_csum {
                    n.clear_data_csum();
                }
                n.flags |= miss;
                n
            }))
    }

    /// Replace the pointer to data block `logical` of `ino` with `f(old)`
    /// (pool migration). Holes stay holes: returns `None` for them.
    pub(crate) fn remap(
        &mut self,
        ino: u64,
        logical: u64,
        f: impl FnOnce(&BlockPtr) -> Result<BlockPtr, FsError>,
    ) -> Result<Option<BlockPtr>, FsError> {
        let per = self.per_ind();
        let d = self.inode(ino)?;
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let Some((path, n)) = ptr_path(logical, d.levels, tail, per) else {
            return Ok(None);
        };
        self.cow_path(ino, logical, false)?;
        let d = self.inode(ino)?;
        let top = *path.first().ok_or(FsError::Corrupt)?;
        let rec = self.rec(ino)?;
        let mut ptr = inode::tail_ptr(rec, d.xattr_len, top)?;
        let mut at = Parent::Tail(top);
        let s = |l: u8| span(per as u64, l).ok_or(FsError::TooBig);
        let mut first = top as u64 * s(d.levels)?;
        for depth in 1..n {
            if ptr.is_hole() {
                return Ok(None);
            }
            let level = d.levels - (depth as u8 - 1);
            let slot = *path.get(depth).ok_or(FsError::Corrupt)?;
            let exp = self.ind_expect(ino, d.generation, level, first);
            let pl = self.block(&ptr, &exp)?;
            let off = slot * BlockPtr::SIZE;
            let child =
                BlockPtr::from_bytes(pl.get(off..off + BlockPtr::SIZE).ok_or(FsError::Corrupt)?)?;
            at = Parent::Ind {
                addr: ptr,
                level,
                first,
                slot,
            };
            first += slot as u64 * s(level - 1)?;
            ptr = child;
        }
        if ptr.is_hole() {
            return Ok(None);
        }
        let new = f(&ptr)?;
        self.set_ptr(ino, d.generation, at, &new)?;
        Ok(Some(ptr))
    }

    /// Move the pointer of mapped block `from` of `ino` to the hole at
    /// `to` (collapse/insert range): the data block itself stays.
    pub(crate) fn move_block(&mut self, ino: u64, from: u64, to: u64) -> Result<(), FsError> {
        let Some(p) = self.remap(ino, from, |_| Ok(BlockPtr::NULL))? else {
            return Err(FsError::Corrupt);
        };
        self.add_nsub_count(ino, p.nsub, false)?;
        self.bmap(ino, to, Create::Place(p))?;
        Ok(())
    }

    /// The pool data blocks of `d` go to: its own if that pool still has
    /// disks taking data, else the default pool.
    fn data_pool(&self, d: &tess_format::inode::DiskInode) -> u16 {
        let p = d.pool;
        if self
            .geo
            .disks
            .iter()
            .any(|x| x.takes(super::geo::Use::Data(p)))
        {
            p
        } else {
            self.geo.default_pool()
        }
    }

    /// `(preferred_pool, fallback_pool)` for data block `logical` of `d`
    /// (§6.3, §17.2): blocks `< fast_tier_blocks` prefer the fast-tier pool
    /// and spill to `data_pool(d)` when full.
    pub(crate) fn target_data_pool(
        &self,
        d: &tess_format::inode::DiskInode,
        logical: u64,
    ) -> (u16, u16) {
        let main = self.data_pool(d);
        if d.fast_tier_blocks > 0
            && logical < u64::from(d.fast_tier_blocks)
            && let Some(ft) = self.geo.fast_tier_pool()
            && self
                .geo
                .disks
                .iter()
                .any(|x| x.takes(super::geo::Use::Data(ft)) && !self.alloc.is_down(x.index))
        {
            return (ft, main);
        }
        (main, main)
    }

    /// Allocate `nsub` subblocks (`1..=S`) for `logical` of `ino`, spilling
    /// from the fast-tier pool to `d.pool` with `ILL_PLACED` set if the fast
    /// tier is out of space (§10.2, §17.2).
    fn alloc_file_data_sub(
        &mut self,
        ino: u64,
        d: &tess_format::inode::DiskInode,
        logical: u64,
        nsub: u16,
    ) -> Result<(BlockPtr, u8), FsError> {
        let (pref, fallback) = self.target_data_pool(d, logical);
        let n = self.data_copies(d);
        match self.alloc_sub_ptr(super::geo::Use::Data(pref), n, nsub) {
            Ok(p) => Ok((p, n)),
            Err(FsError::NoSpace) if pref != fallback => {
                let p = self.alloc_sub_ptr(super::geo::Use::Data(fallback), n, nsub)?;
                let mut d2 = self.inode(ino)?;
                if d2.flags & inode::iflags::ILL_PLACED == 0 {
                    d2.flags |= inode::iflags::ILL_PLACED;
                    self.put_inode(ino, &d2)?;
                }
                Ok((p, n))
            }
            Err(e) => Err(e),
        }
    }

    pub(crate) fn add_nsub_count(
        &mut self,
        ino: u64,
        count: u16,
        grow: bool,
    ) -> Result<(), FsError> {
        if count == 0 {
            return Ok(());
        }
        let mut d = self.inode(ino)?;
        let c = u64::from(count);
        d.nsub = if grow {
            d.nsub + c
        } else {
            d.nsub.checked_sub(c).ok_or(FsError::Corrupt)?
        };
        self.put_inode(ino, &d)
    }

    fn add_nsub(&mut self, ino: u64, grow: bool) -> Result<(), FsError> {
        let s = self.geo.subs_per_block() as u16;
        self.add_nsub_count(ino, s, grow)
    }

    /// Free every block mapping logical blocks `>= from`, and indirect
    /// blocks left empty.
    pub fn truncate_blocks(&mut self, ino: u64, from: u64) -> Result<(), FsError> {
        self.free_range(ino, from, u64::MAX)
    }

    /// Free every block mapping logical blocks in `from..to`, and indirect
    /// blocks left empty (truncate, hole punching).
    pub fn free_range(&mut self, ino: u64, from: u64, to: u64) -> Result<(), FsError> {
        let mut unlimited = u64::MAX;
        self.free_range_budget(ino, from, to, &mut unlimited)
    }

    /// [`Self::free_range`] freeing at most `*budget` data blocks (it is
    /// decremented); blocks past the budget stay. Returns once the budget
    /// is spent or the range is empty.
    pub fn free_range_budget(
        &mut self,
        ino: u64,
        from: u64,
        to: u64,
        budget: &mut u64,
    ) -> Result<(), FsError> {
        if from >= to {
            return Ok(());
        }
        // Freed metadata blocks of `ino` may be reused for anything: no
        // other node may keep them cached.
        self.need(
            tess_proto::types::TokenKey::InodeObj { ino },
            tess_proto::types::Mode::Xw,
        )?;
        let d = self.inode(ino)?;
        let per = self.per_ind() as u64;
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let top_span = span(per, d.levels).ok_or(FsError::TooBig)?;
        for i in 0..tail {
            let first = i as u64 * top_span;
            if first.saturating_add(top_span) <= from || first >= to {
                continue;
            }
            let rec = self.rec(ino)?;
            let mut p = inode::tail_ptr(rec, d.xattr_len, i)?;
            if p.is_hole() {
                continue;
            }
            if *budget == 0 {
                break;
            }
            let r = (from, to);
            if self.shared(ino, &p)? {
                if first >= from && first.saturating_add(top_span) <= to {
                    // Wholly freed: the snapshot keeps it as it is.
                    let n = self.release_tree(ino, d.generation, &p, d.levels, first)?;
                    *budget = budget.saturating_sub(n);
                    self.set_tail_ptr(ino, i, &BlockPtr::NULL)?;
                    continue;
                }
                p = self.cow_ind_or_leaf(ino, Parent::Tail(i), &p, d.levels, first)?;
            }
            if self.free_tree(ino, d.generation, &p, d.levels, first, r, budget)? {
                self.set_tail_ptr(ino, i, &BlockPtr::NULL)?;
            }
        }
        Ok(())
    }

    /// Free the part of the subtree at `a` (of `level`, covering from
    /// `first`) that maps blocks in `r.0..r.1`, at most `*budget` data
    /// blocks. Returns whether `a` itself was freed.
    #[allow(clippy::too_many_arguments)]
    fn free_tree(
        &mut self,
        ino: u64,
        gen_: u32,
        p: &BlockPtr,
        level: u8,
        first: u64,
        r: (u64, u64),
        budget: &mut u64,
    ) -> Result<bool, FsError> {
        if level == 0 {
            if first < r.0 || first >= r.1 || *budget == 0 {
                return Ok(false);
            }
            *budget -= 1;
            self.release_ptr(ino, p)?;
            self.add_nsub_count(ino, p.nsub, false)?;
            return Ok(true);
        }
        let per = self.per_ind();
        let child_span = span(per as u64, level - 1).ok_or(FsError::TooBig)?;
        let exp = self.ind_expect(ino, gen_, level, first);
        let children = ind_ptrs(self.block(p, &exp)?, per)?;
        let mut left = 0;
        for (j, c) in children.iter().enumerate() {
            if c.is_hole() {
                continue;
            }
            let cf = first + j as u64 * child_span;
            let at = Parent::Ind {
                addr: *p,
                level,
                first,
                slot: j,
            };
            if cf.saturating_add(child_span) <= r.0 || cf >= r.1 || *budget == 0 {
                left += 1;
                continue;
            }
            let mut c = *c;
            if level > 1 && self.shared(ino, &c)? {
                if cf >= r.0 && cf.saturating_add(child_span) <= r.1 {
                    let n = self.release_tree(ino, gen_, &c, level - 1, cf)?;
                    *budget = budget.saturating_sub(n);
                    self.set_ptr(ino, gen_, at, &BlockPtr::NULL)?;
                    continue;
                }
                c = self.cow_ind_or_leaf(ino, at, &c, level - 1, cf)?;
            }
            if self.free_tree(ino, gen_, &c, level - 1, cf, r, budget)? {
                self.set_ptr(ino, gen_, at, &BlockPtr::NULL)?;
            } else {
                left += 1;
            }
        }
        if left > 0 {
            return Ok(false);
        }
        self.release_ptr(ino, p)?;
        self.add_nsub_count(ino, p.nsub, false)?;
        Ok(true)
    }

    /// Private copy of shared indirect block `p` (level > 0), pointed to
    /// from `at`; a data block (level 0) is released as it is.
    fn cow_ind_or_leaf(
        &mut self,
        ino: u64,
        at: Parent,
        p: &BlockPtr,
        level: u8,
        first: u64,
    ) -> Result<BlockPtr, FsError> {
        if level == 0 {
            return Ok(*p);
        }
        let g = self.inode(ino)?.generation;
        self.cow_ind(ino, g, at, p, level, first)
    }

    /// [`Ctx::next_mapped`] with the block's whole pointer (its copies).
    pub(crate) fn next_mapped_ptr(
        &mut self,
        ino: u64,
        from: u64,
    ) -> Result<Option<(u64, BlockPtr)>, FsError> {
        let d = self.inode(ino)?;
        if d.flags & inode::iflags::INLINE_DATA != 0 {
            return Ok(None);
        }
        let per = self.per_ind() as u64;
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let top_span = span(per, d.levels).ok_or(FsError::Corrupt)?;
        let start_i = usize::try_from(from / top_span).unwrap_or(tail);
        for i in start_i..tail {
            let first = i as u64 * top_span;
            if first.saturating_add(top_span) <= from {
                continue;
            }
            let rec = self.rec(ino)?;
            let p = inode::tail_ptr(rec, d.xattr_len, i)?;
            if p.is_hole() {
                continue;
            }
            if let Some(m) = self.next_in_tree(ino, d.generation, &p, d.levels, first, from)? {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    /// The first mapped logical block at or after `from`: `(logical,
    /// address, unwritten)`.
    pub fn next_mapped(
        &mut self,
        ino: u64,
        from: u64,
    ) -> Result<Option<(u64, DiskAddr, bool)>, FsError> {
        Ok(self
            .next_mapped_ptr(ino, from)?
            .map(|(l, p)| (l, p.addr[0], p.flags & ptr_flags::UNWRITTEN != 0)))
    }

    fn next_in_tree(
        &mut self,
        ino: u64,
        gen_: u32,
        p: &BlockPtr,
        level: u8,
        first: u64,
        from: u64,
    ) -> Result<Option<(u64, BlockPtr)>, FsError> {
        if level == 0 {
            return Ok((first >= from).then_some((first, *p)));
        }
        let per = self.per_ind();
        let child_span = span(per as u64, level - 1).ok_or(FsError::Corrupt)?;
        let start_j = if from > first {
            usize::try_from((from - first) / child_span).unwrap_or(per)
        } else {
            0
        };
        if start_j >= per {
            return Ok(None);
        }
        let exp = self.ind_expect(ino, gen_, level, first);
        if level == 1 {
            let pl = self.block(p, &exp)?;
            for j in start_j..per {
                let off = j * BlockPtr::SIZE;
                let c = BlockPtr::from_bytes(
                    pl.get(off..off + BlockPtr::SIZE).ok_or(FsError::Corrupt)?,
                )?;
                if !c.is_hole() {
                    return Ok(Some((first + j as u64, c)));
                }
            }
            return Ok(None);
        }
        for j in start_j..per {
            let cf = first + j as u64 * child_span;
            let off = j * BlockPtr::SIZE;
            let c = {
                let pl = self.block(p, &exp)?;
                BlockPtr::from_bytes(pl.get(off..off + BlockPtr::SIZE).ok_or(FsError::Corrupt)?)?
            };
            if c.is_hole() {
                continue;
            }
            if let Some(m) = self.next_in_tree(ino, gen_, &c, level - 1, cf, from)? {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    /// Every block or fragment the block map of `ino` references, with its
    /// `nsub` count and level (0 = data, else indirect), in tree order (fsck).
    /// An entry with level [`SAME_FG`] is no reference: its block has two
    /// copies in one failure group.
    pub(crate) fn block_refs(&mut self, ino: u64) -> Result<Vec<(DiskAddr, u16, u8)>, FsError> {
        let d = self.inode(ino)?;
        let mut out = Vec::new();
        for (_, a) in d.xattr_blk.replicas() {
            out.push((*a, d.xattr_blk.nsub, 0));
        }
        if d.flags & inode::iflags::INLINE_DATA != 0 {
            return Ok(out);
        }
        let per = self.per_ind() as u64;
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let top_span = span(per, d.levels).ok_or(FsError::Corrupt)?;
        for i in 0..tail {
            let rec = self.rec(ino)?;
            let p = inode::tail_ptr(rec, d.xattr_len, i)?;
            if !p.is_hole() {
                self.refs_tree(
                    ino,
                    d.generation,
                    &p,
                    d.levels,
                    i as u64 * top_span,
                    &mut out,
                )?;
            }
        }
        Ok(out)
    }

    /// [`Ctx::block_refs`] a window at a time (fsck, §15.4): the blocks
    /// of `ino` from logical block `from` on, reading at most about
    /// `budget` indirect blocks, and where the next window starts (`None`:
    /// done). An indirect block is listed by the window its first logical
    /// block falls in; a window ends only between two children of an
    /// indirect block (never at a first child), so none is listed twice.
    /// A tree larger than the cache walked whole re-read every block on
    /// each try, each read evicting an earlier one (release7: an offline
    /// check read 34 GiB from one disk in 6 minutes and did not end).
    pub(crate) fn block_refs_from(
        &mut self,
        ino: u64,
        from: u64,
        budget: u32,
    ) -> Result<RefsPage, FsError> {
        let d = self.inode(ino)?;
        let mut out = Vec::new();
        if from == 0 {
            for (_, a) in d.xattr_blk.replicas() {
                out.push((*a, d.xattr_blk.nsub, 0));
            }
        }
        if d.flags & inode::iflags::INLINE_DATA != 0 {
            return Ok((out, None));
        }
        let per = self.per_ind() as u64;
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let top_span = span(per, d.levels).ok_or(FsError::Corrupt)?;
        let mut w = RefsWin {
            from,
            budget,
            next: None,
            missing: false,
        };
        for i in 0..tail {
            let first = i as u64 * top_span;
            if first.saturating_add(top_span) <= from {
                continue;
            }
            let rec = self.rec(ino)?;
            let p = inode::tail_ptr(rec, d.xattr_len, i)?;
            if p.is_hole() {
                continue;
            }
            if i > 0 && first > from && w.budget == 0 {
                w.next = Some(first);
                break;
            }
            self.refs_win(ino, d.generation, &p, d.levels, first, &mut w, &mut out)?;
            if w.next.is_some() {
                break;
            }
        }
        if w.missing {
            return Err(FsError::Need);
        }
        Ok((out, w.next))
    }

    #[allow(clippy::too_many_arguments)]
    fn refs_win(
        &mut self,
        ino: u64,
        gen_: u32,
        p: &BlockPtr,
        level: u8,
        first: u64,
        w: &mut RefsWin,
        out: &mut Vec<(DiskAddr, u16, u8)>,
    ) -> Result<(), FsError> {
        if first >= w.from {
            self.refs_ptr(p, level, out);
        }
        if level == 0 {
            return Ok(());
        }
        let per = self.per_ind();
        let child_span = span(per as u64, level - 1).ok_or(FsError::Corrupt)?;
        let exp = self.ind_expect(ino, gen_, level, first);
        w.budget = w.budget.saturating_sub(1);
        let children = match self.block(p, &exp) {
            Ok(b) => ind_ptrs(b, per)?,
            // Every read of the window is queued at once.
            Err(FsError::Need) => {
                w.missing = true;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        for (j, c) in children.iter().enumerate() {
            let cf = first + j as u64 * child_span;
            if c.is_hole() || cf.saturating_add(child_span) <= w.from {
                continue;
            }
            // Out of budget: stop before a later child of an indirect
            // block (one listed already), never before its first.
            if level > 1 && j > 0 && cf > w.from && w.budget == 0 {
                w.next = Some(cf);
                return Ok(());
            }
            self.refs_win(ino, gen_, c, level - 1, cf, w, out)?;
            if w.next.is_some() {
                return Ok(());
            }
        }
        Ok(())
    }

    /// List the copies of `p` (and a same failure group report).
    fn refs_ptr(&self, p: &BlockPtr, level: u8, out: &mut Vec<(DiskAddr, u16, u8)>) {
        for (_, a) in p.replicas() {
            out.push((*a, p.nsub, level));
        }
        let mut fgs: Vec<u32> = Vec::new();
        for (_, a) in p.replicas() {
            fgs.push(self.geo.disk(a.disk).map_or(u32::MAX, |d| d.fg));
        }
        fgs.sort_unstable();
        if fgs.windows(2).any(|w| w.first() == w.get(1)) {
            out.push((p.addr[0], p.nsub, SAME_FG));
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn refs_tree(
        &mut self,
        ino: u64,
        gen_: u32,
        p: &BlockPtr,
        level: u8,
        first: u64,
        out: &mut Vec<(DiskAddr, u16, u8)>,
    ) -> Result<(), FsError> {
        // Every copy is referenced (§12).
        for (_, a) in p.replicas() {
            out.push((*a, p.nsub, level));
        }
        // Two copies in one failure group (§12.2): reported by fsck.
        let mut fgs: Vec<u32> = Vec::new();
        for (_, a) in p.replicas() {
            fgs.push(self.geo.disk(a.disk).map_or(u32::MAX, |d| d.fg));
        }
        fgs.sort_unstable();
        if fgs.windows(2).any(|w| w.first() == w.get(1)) {
            out.push((p.addr[0], p.nsub, SAME_FG));
        }
        if level == 0 {
            return Ok(());
        }
        let per = self.per_ind();
        let child_span = span(per as u64, level - 1).ok_or(FsError::Corrupt)?;
        let exp = self.ind_expect(ino, gen_, level, first);
        let children = ind_ptrs(self.block(p, &exp)?, per)?;
        // A missing block does not stop the walk: every read it can see
        // is queued at once (fsck walks trees bigger than the cache).
        let mut missing = false;
        for (j, c) in children.iter().enumerate() {
            if !c.is_hole() {
                match self.refs_tree(ino, gen_, c, level - 1, first + j as u64 * child_span, out) {
                    Err(FsError::Need) => missing = true,
                    r => r?,
                }
            }
        }
        if missing { Err(FsError::Need) } else { Ok(()) }
    }

    /// Blocks of `ino` with all their copies, for a replica compare
    /// (§18.5, GPFS `mmrestripefs --check-conflicting-replicas`): with
    /// `meta` its metadata blocks (extended attribute block, indirect
    /// blocks, and the blocks of directories, symbolic links and system
    /// files), each with logical [`u64::MAX`] but leaves; else the data
    /// blocks of a regular file whose logical block is in `[from, to)`.
    pub(crate) fn replica_ptrs(
        &mut self,
        ino: u64,
        meta: bool,
        from: u64,
        to: u64,
    ) -> Result<ReplicaPtrs, FsError> {
        let d = match self.inode(ino) {
            Err(FsError::Stale) => return Ok((Vec::new(), None)),
            r => r?,
        };
        let mut out = Vec::new();
        if meta && from == 0 && !d.xattr_blk.is_hole() {
            out.push((u64::MAX, d.xattr_blk));
        }
        if d.flags & inode::iflags::INLINE_DATA != 0 {
            return Ok((out, None));
        }
        let meta_leaf = d.is_dir()
            || d.mode & tess_format::inode::mode::S_IFMT == tess_format::inode::mode::S_IFLNK
            || ino < super::geo::sysino::FIRST_USER;
        if !meta && meta_leaf {
            return Ok((out, None));
        }
        let per = self.per_ind() as u64;
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let top_span = span(per, d.levels).ok_or(FsError::Corrupt)?;
        // Metadata too goes in windows (§18.5): `[from, to)` is the range
        // of logical blocks whose leaves and indirect blocks are listed
        // (an indirect block is listed by the window of its first block;
        // the xattr block by the first window). `next`: the first logical
        // block of the next mapped subtree past the window, where the next
        // window starts (holes are skipped: a sparse or deep tree is not
        // walked a window at a time over its whole span, wi16's scrub).
        let mut next = None;
        for i in 0..tail {
            let first = i as u64 * top_span;
            if first.saturating_add(top_span) <= from {
                continue;
            }
            let rec = self.rec(ino)?;
            let p = inode::tail_ptr(rec, d.xattr_len, i)?;
            if p.is_hole() {
                continue;
            }
            if first >= to {
                next = Some(first);
                break;
            }
            let w = (meta, meta_leaf, from, to);
            self.replica_tree(
                ino,
                d.generation,
                &p,
                d.levels,
                first,
                w,
                &mut out,
                &mut next,
            )?;
            if next.is_some() {
                break;
            }
        }
        Ok((out, next))
    }

    #[allow(clippy::too_many_arguments)]
    fn replica_tree(
        &mut self,
        ino: u64,
        gen_: u32,
        p: &BlockPtr,
        level: u8,
        first: u64,
        (meta, meta_leaf, from, to): (bool, bool, u64, u64),
        out: &mut Vec<(u64, BlockPtr)>,
        next: &mut Option<u64>,
    ) -> Result<(), FsError> {
        if level == 0 {
            let leaf = if meta { meta_leaf } else { true } && first >= from && first < to;
            if leaf {
                out.push((first, *p));
            }
            return Ok(());
        }
        if meta && first >= from && first < to {
            out.push((u64::MAX, *p));
        }
        let per = self.per_ind();
        let child_span = span(per as u64, level - 1).ok_or(FsError::Corrupt)?;
        let exp = self.ind_expect(ino, gen_, level, first);
        let children = ind_ptrs(self.block(p, &exp)?, per)?;
        for (j, c) in children.iter().enumerate() {
            let cf = first + j as u64 * child_span;
            // Data leaves of a file: nothing below for metadata.
            if c.is_hole()
                || cf.saturating_add(child_span) <= from
                || (meta && !meta_leaf && level == 1)
            {
                continue;
            }
            if cf >= to {
                *next = Some(cf);
                return Ok(());
            }
            self.replica_tree(
                ino,
                gen_,
                c,
                level - 1,
                cf,
                (meta, meta_leaf, from, to),
                out,
                next,
            )?;
            if next.is_some() {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Logical blocks of `ino` that are mapped, in `[from, to)`, sorted.
    pub(crate) fn mapped_logicals(
        &mut self,
        ino: u64,
        from: u64,
        to: u64,
    ) -> Result<Vec<u64>, FsError> {
        let d = self.inode(ino)?;
        let mut out = Vec::new();
        if d.flags & inode::iflags::INLINE_DATA != 0 {
            return Ok(out);
        }
        let per = self.per_ind() as u64;
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let top_span = span(per, d.levels).ok_or(FsError::Corrupt)?;
        for i in 0..tail {
            let first = i as u64 * top_span;
            if first >= to || first.saturating_add(top_span) <= from {
                continue;
            }
            let rec = self.rec(ino)?;
            let p = inode::tail_ptr(rec, d.xattr_len, i)?;
            if !p.is_hole() {
                self.mapped_tree(ino, d.generation, &p, d.levels, first, (from, to), &mut out)?;
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn mapped_tree(
        &mut self,
        ino: u64,
        gen_: u32,
        a: &BlockPtr,
        level: u8,
        first: u64,
        range: (u64, u64),
        out: &mut Vec<u64>,
    ) -> Result<(), FsError> {
        if level == 0 {
            if (range.0..range.1).contains(&first) {
                out.push(first);
            }
            return Ok(());
        }
        let per = self.per_ind();
        let child_span = span(per as u64, level - 1).ok_or(FsError::Corrupt)?;
        let exp = self.ind_expect(ino, gen_, level, first);
        let children = ind_ptrs(self.block(a, &exp)?, per)?;
        for (j, c) in children.iter().enumerate() {
            let cf = first + j as u64 * child_span;
            if c.is_hole() || cf >= range.1 || cf.saturating_add(child_span) <= range.0 {
                continue;
            }
            self.mapped_tree(ino, gen_, c, level - 1, cf, range, out)?;
        }
        Ok(())
    }

    /// Repair the metadata copies of `ino` on disk `disk` (§12.7): every
    /// copy there of its metadata blocks (indirect blocks, its xattr
    /// block, and the data blocks of directories, symlinks and system
    /// files) is rewritten from another copy, and blocks with fewer than
    /// the file system's metadata copies (written while a disk was down)
    /// get the missing ones. The caller holds the barrier in `XW`: nobody
    /// else writes metadata meanwhile. Returns the copies queued.
    pub(crate) fn repair_meta_of(&mut self, ino: u64, fix: MetaFix) -> Result<u64, FsError> {
        if let MetaFix::MoveOff(disk) = fix
            && super::snap::snapped(ino)
            && !self.geo.snaps.is_empty()
        {
            return self.move_chain_meta_off(ino, disk);
        }
        let d = match self.inode(ino) {
            Err(FsError::Stale) => return Ok(0),
            r => r?,
        };
        let mut n = 0;
        let from = self.repair_win.map_or(0, |w| w.0);
        if from == 0 && !d.xattr_blk.is_hole() {
            let np = self.fix_meta_copies(&d.xattr_blk, fix, true, &mut n)?;
            if np != d.xattr_blk {
                let mut d2 = self.inode(ino)?;
                d2.xattr_blk = np;
                self.put_inode(ino, &d2)?;
            }
        }
        if d.flags & inode::iflags::INLINE_DATA != 0 {
            return Ok(n);
        }
        let meta_leaf = d.is_dir()
            || d.mode & tess_format::inode::mode::S_IFMT == tess_format::inode::mode::S_IFLNK
            || ino < super::geo::sysino::FIRST_USER;
        let per = self.per_ind() as u64;
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let top_span = span(per, d.levels).ok_or(FsError::Corrupt)?;
        for i in 0..tail {
            // Wholly before the window: done by an earlier one.
            if (i as u64 + 1).saturating_mul(top_span) <= from {
                continue;
            }
            let rec = self.rec(ino)?;
            let p = inode::tail_ptr(rec, d.xattr_len, i)?;
            if p.is_hole() {
                continue;
            }
            let (gen_, levels) = (d.generation, d.levels);
            self.repair_tree(
                ino,
                gen_,
                &p,
                Parent::Tail(i),
                levels,
                i as u64 * top_span,
                fix,
                meta_leaf,
                &mut n,
            )?;
        }
        Ok(n)
    }

    #[allow(clippy::too_many_arguments)]
    /// Repair the subtree of block `p`, pointed to from `at`: a block's
    /// new pointer goes into its parent before anything below it is
    /// looked at, so lookups during the walk (allocations reading the
    /// alloc map) see where it is now.
    fn repair_tree(
        &mut self,
        ino: u64,
        gen_: u32,
        p: &BlockPtr,
        at: Parent,
        level: u8,
        first: u64,
        fix: MetaFix,
        meta_leaf: bool,
        n: &mut u64,
    ) -> Result<BlockPtr, FsError> {
        // A window (§18.2): blocks from its first logical block on, at
        // most its budget of them; where it stopped is the next one's
        // start. An indirect block before the window was done with the
        // window that reached its first leaf.
        if let Some((from, budget)) = self.repair_win {
            if self.repair_next.is_some() {
                return Ok(*p);
            }
            if ino == super::geo::sysino::INODE_FILE && from == 0 && first > 0 {
                self.repair_next = Some(first);
                return Ok(*p);
            }
            if first >= from {
                if budget == 0 {
                    self.repair_next = Some(first);
                    return Ok(*p);
                }
                let counts = if ino == super::geo::sysino::INODE_FILE {
                    level == 0
                } else {
                    level > 0 || meta_leaf
                };
                if counts {
                    self.repair_win = Some((from, budget - 1));
                }
            } else if level == 0 {
                return Ok(*p);
            }
        }
        let in_win = self.repair_win.is_none_or(|w| first >= w.0);
        if level == 0 {
            // (The descriptor names some of these blocks: written again
            // once the job is done, `Fs::desc_names_changed`.)
            if !meta_leaf {
                return Ok(*p);
            }
            // The blocks the descriptor names keep extra copies: until
            // the descriptor is written again it may name them.
            use super::geo::sysino;
            if ino == sysino::INODE_FILE && first > 0 && self.locks.is_enabled() {
                let ipb = self.geo.inodes_per_block();
                let ipu = (self.geo.sub_size() / (self.geo.inode_size.max(1) as u64)).max(1);
                let units_per_blk = (ipb / ipu).max(1);
                let want = usize::from(self.geo.repl_meta.max(1));
                let mode = match fix {
                    MetaFix::Repair(d) if d != 0 && p.replicas().count() == want => {
                        tess_proto::types::Mode::Ro
                    }
                    _ => tess_proto::types::Mode::Xw,
                };
                let first_u = first.saturating_mul(units_per_blk);
                for u in first_u..first_u.saturating_add(units_per_blk) {
                    self.need(tess_proto::types::TokenKey::InodeRec { unit: u }, mode)?;
                }
            }
            let named = matches!(ino, sysino::DISKTAB | sysino::POOLTAB | sysino::JNLTAB)
                || (ino == sysino::INODE_FILE && first == 0);
            let np = self.fix_meta_copies(p, fix, !named, n)?;
            if np != *p
                && (sysino::ALLOC_MAP..sysino::ALLOC_MAP + u64::from(super::geo::MAX_POOLS))
                    .contains(&ino)
            {
                // Looked up again (from this transaction's pointers).
                self.alloc.remove_seg(&(ino, first));
            }
            if ino == sysino::INODE_FILE && first == 0 && np != *p {
                // Records of inodes below `ipb` are found through it.
                self.tx.x().ifile_root = Some(np);
            }
            if np != *p {
                self.set_ptr(ino, gen_, at, &np)?;
            }
            return Ok(np);
        }
        // Read through the pointer as it is on disk: a copy added below is
        // made only when this transaction applies (a read queued through
        // the new pointer could go to it).
        let exp0 = self.ind_expect(ino, gen_, level, first);
        self.block(p, &exp0)?;
        let np = if in_win {
            self.fix_meta_copies(p, fix, true, n)?
        } else {
            *p
        };
        if np != *p {
            self.set_ptr(ino, gen_, at, &np)?;
        }
        let per = self.per_ind();
        let child_span = span(per as u64, level - 1).ok_or(FsError::Corrupt)?;
        let exp = self.ind_expect(ino, gen_, level, first);
        let children = ind_ptrs(self.block(&np, &exp)?, per)?;
        for (j, c) in children.iter().enumerate() {
            if c.is_hole() {
                continue;
            }
            let cf = first + j as u64 * child_span;
            if let Some((from, _)) = self.repair_win
                && cf.saturating_add(child_span) <= from
            {
                continue;
            }
            let at = Parent::Ind {
                addr: np,
                level,
                first,
                slot: j,
            };
            self.repair_tree(ino, gen_, c, at, level - 1, cf, fix, meta_leaf, n)?;
        }
        Ok(np)
    }

    /// Metadata block `p` as `fix` says; `free`: copies past the metadata
    /// copies may be freed. Returns its pointer (changed if copies were
    /// added, moved or freed).
    fn fix_meta_copies(
        &mut self,
        p: &BlockPtr,
        fix: MetaFix,
        free: bool,
        n: &mut u64,
    ) -> Result<BlockPtr, FsError> {
        match fix {
            MetaFix::Repair(disk) => self.fix_repair(p, disk, free, n),
            MetaFix::MoveOff(disk) => self.fix_move_off(p, disk, n),
        }
    }

    /// Metadata block `p` off disk `d` (emptied or lost, §18.2, GPFS
    /// `mmdeldisk`): its copies on `d` are freed and it gets copies on
    /// other metadata disks (other failure groups than its remaining
    /// copies) up to the metadata copies, made from a copy not on `d` if
    /// there is one. Cached units of the block follow its first copy.
    fn fix_move_off(&mut self, p: &BlockPtr, d: u32, n: &mut u64) -> Result<BlockPtr, FsError> {
        if !p.replicas().any(|(_, a)| a.disk == d) {
            return Ok(*p);
        }
        let bs = self.geo.block_size() as u64;
        let keep: Vec<DiskAddr> = p
            .replicas()
            .map(|(_, a)| *a)
            .filter(|a| a.disk != d)
            .collect();
        let down = self.alloc.down_snapshot();
        let src = self.meta_src(p, d)?;
        // Until one of the copies made here is written, unless one stays.
        let mut spare = src.is_some();
        let (from, from_alt) = match src {
            Some(s) => s,
            // Only on `d`: readable while it is up.
            None if !down.contains(&d) => {
                let a = p
                    .replicas()
                    .map(|(_, a)| *a)
                    .find(|a| a.disk == d)
                    .ok_or(FsError::Io)?;
                (self.loc(a)?, super::cache::Alts::NONE)
            }
            None => return Err(FsError::Io),
        };
        let mut np = *p;
        np.addr = [DiskAddr::NULL; tess_format::MAX_REPL];
        for (s, a) in np.addr.iter_mut().zip(keep.iter()) {
            *s = *a;
        }
        let want = usize::from(self.geo.repl_meta.max(1)).max(1);
        while np.replicas().count() < want {
            let Some(slot) = np.addr.iter().position(|a| a.is_null()) else {
                break;
            };
            let fgs: Vec<u32> = np
                .replicas()
                .filter_map(|(_, x)| self.geo.disk(x.disk).ok().map(|g| g.fg))
                .collect();
            let to = match self.alloc_avoiding(super::geo::Use::Meta, &fgs, false) {
                Ok(a) => a,
                Err(FsError::NoSpace) if np.replicas().count() > 0 => break,
                Err(e) => return Err(e),
            };
            self.tx.copy.push(super::cache::Copy {
                from,
                from_alt,
                to: self.loc(to)?,
                alt: super::cache::Alts::NONE,
                len: bs,
                spare,
            });
            spare = true;
            if let Some(s) = np.addr.get_mut(slot) {
                *s = to;
            }
            *n += 1;
        }
        for (_, a) in p.replicas() {
            if a.disk == d {
                self.free_block(*a)?;
                *n += 1;
            }
        }
        let (old, new) = (self.loc(p.addr[0])?, self.loc(np.addr[0])?);
        if old != new {
            self.tx.rekey(old, new, bs);
        }
        let (l, alt) = self.locs(&np)?;
        self.tx.x().rebase.push((l, bs, alt));
        Ok(np)
    }

    /// Where to copy metadata block `p` from, avoiding disk `skip` (0:
    /// none): its copies on other disks, those on up disks first, each a
    /// fallback for the one before (a copy that turns out unreadable is
    /// not the end of the copy, §12.3). `None` without such a copy.
    fn meta_src(
        &self,
        p: &BlockPtr,
        skip: u32,
    ) -> Result<Option<(super::cache::Loc, super::cache::Alts)>, FsError> {
        let down = self.alloc.down_snapshot();
        let mut v: Vec<DiskAddr> = Vec::new();
        for (_, a) in p.replicas() {
            if a.disk != skip && !down.contains(&a.disk) {
                v.push(*a);
            }
        }
        for (_, a) in p.replicas() {
            if a.disk != skip && down.contains(&a.disk) {
                v.push(*a);
            }
        }
        let Some(first) = v.first() else {
            return Ok(None);
        };
        let mut alt = super::cache::Alts::NONE;
        for (s, a) in alt.0.iter_mut().zip(v.iter().skip(1)) {
            *s = self.loc(*a)?;
        }
        Ok(Some((self.loc(*first)?, alt)))
    }

    /// Metadata block `p`: queue rewrites of its copies on `disk` from
    /// another copy (disk 0: none), add the copies it lacks and (with
    /// `free`) free those past the metadata copies.
    fn fix_repair(
        &mut self,
        p: &BlockPtr,
        disk: u32,
        free: bool,
        n: &mut u64,
    ) -> Result<BlockPtr, FsError> {
        let add = true;
        let bs = self.geo.block_size() as u64;
        let Some((from, from_alt)) = self.meta_src(p, disk)? else {
            // No other copy to read: nothing to rewrite from.
            return Ok(*p);
        };
        let on: Vec<DiskAddr> = p
            .replicas()
            .map(|(_, a)| *a)
            .filter(|a| a.disk == disk)
            .collect();
        for a in on {
            let to = self.loc(a)?;
            self.tx.copy.push(super::cache::Copy {
                from,
                from_alt,
                to,
                alt: super::cache::Alts::NONE,
                len: bs,
                spare: true,
            });
            *n += 1;
        }
        let mut np = *p;
        while add && np.replicas().count() < usize::from(self.geo.repl_meta) {
            let Some(slot) = np.addr.iter().position(|a| a.is_null()) else {
                break;
            };
            let fgs: Vec<u32> = np
                .replicas()
                .filter_map(|(_, x)| self.geo.disk(x.disk).ok().map(|d| d.fg))
                .collect();
            let to = match self.alloc_avoiding(super::geo::Use::Meta, &fgs, true) {
                Ok(a) => a,
                Err(FsError::NoSpace) => break,
                Err(e) => return Err(e),
            };
            let tl = self.loc(to)?;
            self.tx.copy.push(super::cache::Copy {
                from,
                from_alt,
                to: tl,
                alt: super::cache::Alts::NONE,
                len: bs,
                spare: true,
            });
            if let Some(s) = np.addr.get_mut(slot) {
                *s = to;
            }
            *n += 1;
        }
        // More copies than wanted (the metadata copies were lowered): the
        // last ones are freed. Not of blocks a snapshot may share.
        while free
            && np.replicas().count() > usize::from(self.geo.repl_meta.max(1))
            && self.geo.snaps.is_empty()
        {
            let Some(slot) = np.addr.iter().rposition(|a| !a.is_null()) else {
                break;
            };
            if slot == 0 {
                break;
            }
            let a = np.addr.get(slot).copied().ok_or(FsError::Corrupt)?;
            self.free_block(a)?;
            if let Some(s) = np.addr.get_mut(slot) {
                *s = DiskAddr::NULL;
            }
            *n += 1;
        }
        if np != *p {
            // Later writes of its cached units go to every copy.
            let (l, alt) = self.locs(&np)?;
            self.tx.x().rebase.push((l, bs, alt));
        }
        Ok(np)
    }

    /// Read tail pointer `i` of live (`snap_slot == None`) or shadow record
    /// (`snap_slot == Some(slot)`).
    fn tail_ptr_version(
        &mut self,
        ino: u64,
        snap_slot: Option<u16>,
        xattr_len: u16,
        i: usize,
    ) -> Result<BlockPtr, FsError> {
        match snap_slot {
            None => {
                let rec = self.rec(ino)?;
                Ok(inode::tail_ptr(rec, xattr_len, i)?)
            }
            Some(slot) => self.shadow_tail_ptr(slot, ino, xattr_len, i),
        }
    }

    /// Set a block pointer in live (`None`, without triggering record CoW) or
    /// shadow (`Some(slot)`) record or an indirect block (§18.3).
    fn set_ptr_version(
        &mut self,
        ino: u64,
        snap_slot: Option<u16>,
        xattr_len: u16,
        gen_: u32,
        at: Parent,
        p: &BlockPtr,
    ) -> Result<(), FsError> {
        match at {
            Parent::Tail(i) => match snap_slot {
                None => self.set_tail_ptr_nocow(ino, xattr_len, i, p),
                Some(slot) => self.shadow_set_tail_ptr(slot, ino, xattr_len, i, p),
            },
            Parent::Ind {
                addr,
                level,
                first,
                slot,
            } => {
                let exp = self.ind_expect(ino, gen_, level, first);
                self.block_mut(&addr, &exp, |pl| {
                    let off = slot * BlockPtr::SIZE;
                    p.to_bytes(
                        pl.get_mut(off..off + BlockPtr::SIZE)
                            .ok_or(FsError::Corrupt)?,
                    )?;
                    Ok(())
                })
            }
        }
    }

    /// Like [`Self::replica_ptrs`], for an explicit version `(snap_slot, d)`
    /// (`None` = live record, `Some(slot)` = snapshot shadow record, §18.3).
    #[inline(never)]
    pub(crate) fn replica_ptrs_version(
        &mut self,
        ino: u64,
        snap_slot: Option<u16>,
        d: &inode::DiskInode,
        meta: bool,
        from: u64,
        to: u64,
    ) -> Result<ReplicaPtrs, FsError> {
        let mut out = Vec::new();
        if meta && from == 0 && !d.xattr_blk.is_hole() {
            out.push((u64::MAX, d.xattr_blk));
        }
        if d.flags & inode::iflags::INLINE_DATA != 0 {
            return Ok((out, None));
        }
        let meta_leaf = d.is_dir()
            || d.mode & tess_format::inode::mode::S_IFMT == tess_format::inode::mode::S_IFLNK
            || ino < super::geo::sysino::FIRST_USER;
        if !meta && meta_leaf {
            return Ok((out, None));
        }
        let per = self.per_ind() as u64;
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let top_span = span(per, d.levels).ok_or(FsError::Corrupt)?;
        let mut next = None;
        for i in 0..tail {
            let first = i as u64 * top_span;
            if first.saturating_add(top_span) <= from {
                continue;
            }
            let p = self.tail_ptr_version(ino, snap_slot, d.xattr_len, i)?;
            if p.is_hole() {
                continue;
            }
            if first >= to {
                next = Some(first);
                break;
            }
            let w = (meta, meta_leaf, from, to);
            self.replica_tree(
                ino,
                d.generation,
                &p,
                d.levels,
                first,
                w,
                &mut out,
                &mut next,
            )?;
            if next.is_some() {
                break;
            }
        }
        Ok((out, next))
    }

    /// Update leaf block pointer `logical` of `(snap_slot, d)` in place
    /// without CoW or changing `birth` (for snapshot-aware disk emptying, §18.3).
    #[inline(never)]
    pub(crate) fn remap_in_version(
        &mut self,
        ino: u64,
        snap_slot: Option<u16>,
        d: &inode::DiskInode,
        logical: u64,
        f: impl FnOnce(&BlockPtr) -> Result<BlockPtr, FsError>,
    ) -> Result<Option<BlockPtr>, FsError> {
        if d.flags & inode::iflags::INLINE_DATA != 0 {
            return Ok(None);
        }
        let per = self.per_ind();
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let Some((path, n)) = ptr_path(logical, d.levels, tail, per) else {
            return Ok(None);
        };
        let mut at = Parent::Tail(path[0]);
        let mut ptr = self.tail_ptr_version(ino, snap_slot, d.xattr_len, path[0])?;
        let mut first = 0u64;
        for depth in 1..n {
            if ptr.is_hole() {
                return Ok(None);
            }
            let level = (n - depth) as u8;
            let slot = *path.get(depth).ok_or(FsError::Corrupt)?;
            let exp = self.ind_expect(ino, d.generation, level, first);
            let pl = self.block(&ptr, &exp)?;
            let off = slot * BlockPtr::SIZE;
            let child =
                BlockPtr::from_bytes(pl.get(off..off + BlockPtr::SIZE).ok_or(FsError::Corrupt)?)?;
            at = Parent::Ind {
                addr: ptr,
                level,
                first,
                slot,
            };
            let cs = span(per as u64, level - 1).ok_or(FsError::Corrupt)?;
            first += slot as u64 * cs;
            ptr = child;
        }
        if ptr.is_hole() {
            return Ok(None);
        }
        let np = f(&ptr)?;
        if np != ptr {
            self.set_ptr_version(ino, snap_slot, d.xattr_len, d.generation, at, &np)?;
        }
        Ok(Some(ptr))
    }

    /// Whether `addr` is referenced at `logical` by `ino`'s live record OR
    /// any snapshot shadow record of `ino` (for `MoveIntent` safety, §7.9, §18.3).
    #[inline(never)]
    pub(crate) fn chain_bmap_contains(
        &mut self,
        ino: u64,
        logical: u64,
        addr: DiskAddr,
    ) -> Result<bool, FsError> {
        match self.bmap(ino, logical, Create::No) {
            Ok(Some(m)) if m.ptr.replicas().any(|(_, a)| *a == addr) => return Ok(true),
            Err(e @ (FsError::Need | FsError::NeedTok)) => return Err(e),
            _ => {}
        }
        if !super::snap::snapped(ino) || self.geo.snaps.is_empty() {
            return Ok(false);
        }
        let shadows = self.shadow_slots_for(ino)?;
        for (slot, d) in shadows {
            if d.mode & tess_format::inode::mode::S_IFMT != tess_format::inode::mode::S_IFREG {
                continue;
            }
            let mut hit = false;
            let _ = self.remap_in_version(ino, Some(slot), &d, logical, |p| {
                if p.replicas().any(|(_, a)| *a == addr) {
                    hit = true;
                }
                Ok(*p)
            })?;
            if hit {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Like [`Self::fix_move_off`], but defers freeing the copies on disk `d`
    /// and returns `(new_ptr, [(old_addr, Option<new_addr>)])` so version-chain
    /// relocation can patch snapshot dead lists before freeing (§18.3).
    #[inline(never)]
    #[allow(clippy::type_complexity)]
    fn fix_move_off_deferred(
        &mut self,
        p: &BlockPtr,
        d: u32,
        n: &mut u64,
    ) -> Result<(BlockPtr, Vec<(DiskAddr, Option<DiskAddr>)>), FsError> {
        if !p.replicas().any(|(_, a)| a.disk == d) {
            return Ok((*p, Vec::new()));
        }
        let bs = self.geo.block_size() as u64;
        let keep: Vec<DiskAddr> = p
            .replicas()
            .map(|(_, a)| *a)
            .filter(|a| a.disk != d)
            .collect();
        let down = self.alloc.down_snapshot();
        let src = self.meta_src(p, d)?;
        // Until one of the copies made here is written, unless one stays.
        let mut spare = src.is_some();
        let (from, from_alt) = match src {
            Some(s) => s,
            None if !down.contains(&d) => {
                let a = p
                    .replicas()
                    .map(|(_, a)| *a)
                    .find(|a| a.disk == d)
                    .ok_or(FsError::Io)?;
                (self.loc(a)?, super::cache::Alts::NONE)
            }
            None => return Err(FsError::Io),
        };
        let mut np = *p;
        np.addr = [DiskAddr::NULL; tess_format::MAX_REPL];
        for (s, a) in np.addr.iter_mut().zip(keep.iter()) {
            *s = *a;
        }
        let mut added = Vec::new();
        let want = usize::from(self.geo.repl_meta.max(1)).max(1);
        while np.replicas().count() < want {
            let Some(slot) = np.addr.iter().position(|a| a.is_null()) else {
                break;
            };
            let fgs: Vec<u32> = np
                .replicas()
                .filter_map(|(_, x)| self.geo.disk(x.disk).ok().map(|g| g.fg))
                .collect();
            let to = match self.alloc_avoiding(super::geo::Use::Meta, &fgs, false) {
                Ok(a) => a,
                Err(FsError::NoSpace) if np.replicas().count() > 0 => break,
                Err(e) => return Err(e),
            };
            self.tx.copy.push(super::cache::Copy {
                from,
                from_alt,
                to: self.loc(to)?,
                alt: super::cache::Alts::NONE,
                len: bs,
                spare,
            });
            spare = true;
            if let Some(s) = np.addr.get_mut(slot) {
                *s = to;
            }
            added.push(to);
            *n += 1;
        }
        let mut moved = Vec::new();
        let mut added_it = added.into_iter();
        for (_, a) in p.replicas() {
            if a.disk == d {
                moved.push((*a, added_it.next()));
                *n += 1;
            }
        }
        let (old, new) = (self.loc(p.addr[0])?, self.loc(np.addr[0])?);
        if old != new {
            self.tx.rekey(old, new, bs);
        }
        let (l, alt) = self.locs(&np)?;
        self.tx.x().rebase.push((l, bs, alt));
        Ok((np, moved))
    }

    /// Relocate every metadata block (xattr, indirect, dir, symlink) of `ino`'s
    /// entire version chain (live + all snapshot shadow records) off `disk` in
    /// one atomic transaction, deduplicating shared physical blocks, patching
    /// snapshot dead lists, and freeing old copies on `disk` (§18.3).
    #[inline(never)]
    pub(crate) fn move_chain_meta_off(&mut self, ino: u64, disk: u32) -> Result<u64, FsError> {
        let mut versions: Vec<(Option<u16>, inode::DiskInode)> = Vec::new();
        match self.inode(ino) {
            Ok(d) => versions.push((None, d)),
            Err(FsError::Stale) => {}
            Err(e) => return Err(e),
        }
        for (slot, d) in self.shadow_slots_for(ino)? {
            versions.push((Some(slot), d));
        }
        if versions.is_empty() {
            return Ok(0);
        }
        type PtrKey = ([DiskAddr; tess_format::MAX_REPL], u16, u16, u64);
        let mut ptr_remap: BTreeMap<PtrKey, BlockPtr> = BTreeMap::new();
        let mut addr_remap: BTreeMap<DiskAddr, Option<DiskAddr>> = BTreeMap::new();
        let mut visited_inds: BTreeSet<DiskAddr> = BTreeSet::new();
        let mut n = 0u64;

        for (snap_slot, d) in versions {
            // 1. External xattr block.
            if !d.xattr_blk.is_hole() && d.xattr_blk.replicas().any(|(_, a)| a.disk == disk) {
                let np = self.reloc_meta_dedup(
                    &d.xattr_blk,
                    disk,
                    &mut ptr_remap,
                    &mut addr_remap,
                    &mut n,
                )?;
                if np != d.xattr_blk {
                    let mut d2 = d;
                    d2.xattr_blk = np;
                    match snap_slot {
                        None => self.put_inode_nocow(ino, &d2)?,
                        Some(slot) => self.shadow_put_inode(slot, ino, &d2)?,
                    }
                }
            }
            if d.flags & inode::iflags::INLINE_DATA != 0 {
                continue;
            }
            let meta_leaf = d.is_dir()
                || d.mode & tess_format::inode::mode::S_IFMT == tess_format::inode::mode::S_IFLNK;
            let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
            let per = self.per_ind() as u64;
            let top_span = span(per, d.levels).ok_or(FsError::Corrupt)?;
            for i in 0..tail {
                let p = self.tail_ptr_version(ino, snap_slot, d.xattr_len, i)?;
                if p.is_hole() {
                    continue;
                }
                let first = i as u64 * top_span;
                self.move_chain_tree(
                    ino,
                    snap_slot,
                    d.xattr_len,
                    d.generation,
                    &p,
                    Parent::Tail(i),
                    d.levels,
                    first,
                    disk,
                    meta_leaf,
                    &mut ptr_remap,
                    &mut addr_remap,
                    &mut visited_inds,
                    &mut n,
                )?;
            }
        }
        // Patch snapshot dead lists before freeing old physical blocks.
        if !addr_remap.is_empty() {
            self.dead_patch_map(disk, &addr_remap)?;
            for &old_a in addr_remap.keys() {
                self.free_block(old_a)?;
            }
        }
        Ok(n)
    }

    fn reloc_meta_dedup(
        &mut self,
        p: &BlockPtr,
        disk: u32,
        ptr_remap: &mut BTreeMap<([DiskAddr; tess_format::MAX_REPL], u16, u16, u64), BlockPtr>,
        addr_remap: &mut BTreeMap<DiskAddr, Option<DiskAddr>>,
        n: &mut u64,
    ) -> Result<BlockPtr, FsError> {
        if !p.replicas().any(|(_, a)| a.disk == disk) {
            return Ok(*p);
        }
        let key = (p.addr, p.nsub, p.flags, p.birth);
        if let Some(&np) = ptr_remap.get(&key) {
            return Ok(np);
        }
        let (np, moved) = self.fix_move_off_deferred(p, disk, n)?;
        ptr_remap.insert(key, np);
        for (old_a, new_a) in moved {
            addr_remap.insert(old_a, new_a);
        }
        Ok(np)
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn move_chain_tree(
        &mut self,
        ino: u64,
        snap_slot: Option<u16>,
        xattr_len: u16,
        gen_: u32,
        p: &BlockPtr,
        at: Parent,
        level: u8,
        first: u64,
        disk: u32,
        meta_leaf: bool,
        ptr_remap: &mut BTreeMap<([DiskAddr; tess_format::MAX_REPL], u16, u16, u64), BlockPtr>,
        addr_remap: &mut BTreeMap<DiskAddr, Option<DiskAddr>>,
        visited_inds: &mut BTreeSet<DiskAddr>,
        n: &mut u64,
    ) -> Result<(), FsError> {
        if level == 0 {
            if !meta_leaf {
                return Ok(());
            }
            let np = self.reloc_meta_dedup(p, disk, ptr_remap, addr_remap, n)?;
            if np != *p {
                self.set_ptr_version(ino, snap_slot, xattr_len, gen_, at, &np)?;
            }
            return Ok(());
        }
        let exp0 = self.ind_expect(ino, gen_, level, first);
        self.block(p, &exp0)?;
        let np = self.reloc_meta_dedup(p, disk, ptr_remap, addr_remap, n)?;
        if np != *p {
            self.set_ptr_version(ino, snap_slot, xattr_len, gen_, at, &np)?;
        }
        // Only descend each unique indirect block once across the version chain.
        if !visited_inds.insert(p.addr[0]) {
            return Ok(());
        }
        let per = self.per_ind();
        let child_span = span(per as u64, level - 1).ok_or(FsError::Corrupt)?;
        let exp = self.ind_expect(ino, gen_, level, first);
        let children = ind_ptrs(self.block(&np, &exp)?, per)?;
        for (j, c) in children.iter().enumerate() {
            if c.is_hole() || (!meta_leaf && level == 1) {
                continue;
            }
            let cf = first + j as u64 * child_span;
            let cat = Parent::Ind {
                addr: np,
                level,
                first,
                slot: j,
            };
            self.move_chain_tree(
                ino,
                snap_slot,
                xattr_len,
                gen_,
                c,
                cat,
                level - 1,
                cf,
                disk,
                meta_leaf,
                ptr_remap,
                addr_remap,
                visited_inds,
                n,
            )?;
        }
        Ok(())
    }
}

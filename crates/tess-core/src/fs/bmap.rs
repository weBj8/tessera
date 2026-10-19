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

use alloc::vec::Vec;

use tess_format::Fixed;
use tess_format::addr::{BlockPtr, DiskAddr, ptr_flags};
use tess_format::block::BlockType;
use tess_format::inode::{self, MAX_LEVELS, ptr_path, ptrs_per_ind, tail_ptr_count};

use super::{Ctx, FsError, full_ptr, ind_ptrs};

/// Result of a mapping lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mapped {
    /// The first copy (`ptr.addr[0]`).
    pub addr: DiskAddr,
    /// The block's pointer: every copy (§10.6).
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
    /// Preallocate (`fallocate`): allocate a data block flagged
    /// unwritten, without zeroing it. Reads see zeroes until the first
    /// write ([`Create::Data`]) zeroes it and clears the flag.
    Unwritten,
    /// Put this pointer into the hole (a block moved within its file:
    /// collapse and insert range). Fails with `Corrupt` if not a hole.
    Place(BlockPtr),
}

/// Where the pointer to a block lives.
#[derive(Clone, Copy)]
enum Parent {
    Tail(usize),
    Ind {
        addr: DiskAddr,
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

impl Ctx<'_> {
    fn per_ind(&self) -> usize {
        ptrs_per_ind(self.geo.block_size())
    }

    fn ind_expect(&self, ino: u64, gen_: u32, level: u8, first: u64) -> tess_format::block::Expect {
        self.expect(BlockType::Ind, ino, gen_, ind_logical(first, level))
    }

    fn set_ptr(&mut self, ino: u64, gen_: u32, at: Parent, p: &BlockPtr) -> Result<(), FsError> {
        if ino == super::geo::sysino::INODE_FILE {
            self.ifile_changed = true;
            self.cache.ifile.clear();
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
                self.block_mut(addr, &exp, |pl| {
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
    ) -> Result<DiskAddr, FsError> {
        let a = self.alloc_block()?;
        let exp = self.ind_expect(ino, gen_, level, first);
        self.new_block(a, &exp, level, |pl| {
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
        self.set_tail_ptr(ino, 0, &full_ptr(self.geo, a))?;
        for i in 1..n {
            self.set_tail_ptr(ino, i, &BlockPtr::NULL)?;
        }
        Ok(())
    }

    /// Make every block on the path to `logical` of `ino` private
    /// (§15.1): shared indirect blocks, and with `leaf` the block itself,
    /// are copied to new blocks and the shared ones released to the newest
    /// snapshot. Nothing to do without a snapshot.
    pub(crate) fn cow_path(&mut self, ino: u64, logical: u64, leaf: bool) -> Result<(), FsError> {
        if self.geo.snap_cow == 0 || !super::snap::snapped(ino) {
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
            if self.shared(ino, &ptr) {
                ptr = self.cow_ind(ino, d.generation, at, &ptr, level, first)?;
            }
            let slot = *path.get(depth).ok_or(FsError::Corrupt)?;
            let exp = self.ind_expect(ino, d.generation, level, first);
            let pl = self.block(ptr.addr[0], &exp)?;
            let off = slot * BlockPtr::SIZE;
            let child =
                BlockPtr::from_bytes(pl.get(off..off + BlockPtr::SIZE).ok_or(FsError::Corrupt)?)?;
            at = Parent::Ind {
                addr: ptr.addr[0],
                level,
                first,
                slot,
            };
            first += slot as u64 * s(level - 1)?;
            ptr = child;
        }
        if leaf && self.shared(ino, &ptr) {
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
        let payload = self.block(p.addr[0], &exp)?.to_vec();
        let a = self.alloc_block()?;
        self.new_block(a, &exp, level, |pl| {
            pl.get_mut(..payload.len())
                .ok_or(FsError::Corrupt)?
                .copy_from_slice(&payload);
            Ok(())
        })?;
        let np = full_ptr(self.geo, a);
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
            let (level, pl) = self.block_level(p.addr[0], &exp)?;
            let payload = pl.to_vec();
            let a = self.alloc_block()?;
            self.new_block(a, &exp, level, |pl| {
                pl.get_mut(..payload.len())
                    .ok_or(FsError::Corrupt)?
                    .copy_from_slice(&payload);
                Ok(())
            })?;
            np.addr[0] = a;
        } else {
            let pool = self.data_pool(d);
            let n = self.data_copies(d);
            let q = self.alloc_ptr(super::geo::Use::Data(pool), n)?;
            // Preallocated blocks hold nothing to copy.
            if p.flags & ptr_flags::UNWRITTEN == 0 {
                let bs = self.geo.block_size() as u64;
                let ((from, from_alt), (to, alt)) = (self.locs(p)?, self.locs(&q)?);
                self.tx.copy.push(super::cache::Copy {
                    from,
                    from_alt,
                    to,
                    alt,
                    len: bs,
                });
            }
            np.addr = q.addr;
        }
        np.birth = self.geo.snap_epoch;
        self.set_ptr(ino, d.generation, at, &np)?;
        self.release_ptr(ino, p)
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
            let children = ind_ptrs(self.block(p.addr[0], &exp)?, per)?;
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
        self.add_nsub(ino, false)?;
        Ok(n)
    }

    /// Map `logical` of `ino`. Unless `create` is [`Create::No`], holes
    /// (and missing indirect blocks) are allocated.
    pub fn bmap(
        &mut self,
        ino: u64,
        logical: u64,
        create: Create,
    ) -> Result<Option<Mapped>, FsError> {
        let alloc = create != Create::No;
        if alloc {
            // Writes go to private blocks (§15.1).
            self.cow_path(
                ino,
                logical,
                matches!(create, Create::Data | Create::Meta | Create::Whole),
            )?;
        }
        let per = self.per_ind();
        let (path, n, d) = loop {
            let d = self.inode(ino)?;
            let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
            match ptr_path(logical, d.levels, tail, per) {
                Some((p, n)) => break (p, n, d),
                None if alloc => self.add_level(ino)?,
                None => return Ok(None),
            }
        };
        let top = *path.first().ok_or(FsError::Corrupt)?;
        let rec = self.rec(ino)?;
        let mut ptr = inode::tail_ptr(rec, d.xattr_len, top)?;
        let mut at = Parent::Tail(top);
        let mut first = 0u64;
        let s = |l: u8| span(per as u64, l).ok_or(FsError::TooBig);
        first += top as u64 * s(d.levels)?;
        // Walk from the top level down to level 1 (indirect blocks).
        for depth in 1..n {
            let level = d.levels - (depth as u8 - 1);
            if ptr.is_hole() {
                if !alloc {
                    return Ok(None);
                }
                let a = self.new_ind(ino, d.generation, level, first, &[])?;
                ptr = full_ptr(self.geo, a);
                self.set_ptr(ino, d.generation, at, &ptr)?;
                self.add_nsub(ino, true)?;
            }
            let slot = *path.get(depth).ok_or(FsError::Corrupt)?;
            let exp = self.ind_expect(ino, d.generation, level, first);
            let pl = self.block(ptr.addr[0], &exp)?;
            let off = slot * BlockPtr::SIZE;
            let child =
                BlockPtr::from_bytes(pl.get(off..off + BlockPtr::SIZE).ok_or(FsError::Corrupt)?)?;
            at = Parent::Ind {
                addr: ptr.addr[0],
                level,
                first,
                slot,
            };
            first += slot as u64 * s(level - 1)?;
            ptr = child;
        }
        if let Create::Place(given) = create {
            if !ptr.is_hole() {
                return Err(FsError::Corrupt);
            }
            self.set_ptr(ino, d.generation, at, &given)?;
            self.add_nsub(ino, true)?;
            return Ok(Some(Mapped {
                addr: given.addr[0],
                ptr: given,
                new: false,
                unwritten: given.flags & ptr_flags::UNWRITTEN != 0,
            }));
        }
        if !ptr.is_hole() {
            let unwritten = ptr.flags & ptr_flags::UNWRITTEN != 0;
            if unwritten && create == Create::Whole {
                // Stays unwritten until the caller's write is done.
                return Ok(Some(Mapped {
                    addr: ptr.addr[0],
                    ptr,
                    new: false,
                    unwritten: true,
                }));
            }
            if unwritten && matches!(create, Create::Data | Create::Meta) {
                // First write into a preallocated block: it becomes a
                // fresh one (zeroed, then written by the caller).
                if create == Create::Data {
                    self.zero_block(&ptr)?;
                }
                ptr.flags &= !ptr_flags::UNWRITTEN;
                self.set_ptr(ino, d.generation, at, &ptr)?;
                return Ok(Some(Mapped {
                    addr: ptr.addr[0],
                    ptr,
                    new: true,
                    unwritten: false,
                }));
            }
            return Ok(Some(Mapped {
                addr: ptr.addr[0],
                ptr,
                new: false,
                unwritten,
            }));
        }
        if !alloc {
            return Ok(None);
        }
        let mut p = match create {
            // System files (the inode file, quota files) are metadata.
            _ if create == Create::Meta || ino < super::geo::sysino::FIRST_USER => {
                self.alloc_meta_ptr()?
            }
            _ => {
                let pool = self.data_pool(&d);
                let n = self.data_copies(&d);
                self.alloc_ptr(super::geo::Use::Data(pool), n)?
            }
        };
        match create {
            Create::Data => self.zero_block(&p)?,
            Create::Unwritten | Create::Whole => p.flags |= ptr_flags::UNWRITTEN,
            Create::Meta | Create::No | Create::Place(_) => {}
        }
        self.set_ptr(ino, d.generation, at, &p)?;
        self.add_nsub(ino, true)?;
        Ok(Some(Mapped {
            addr: p.addr[0],
            ptr: p,
            new: create != Create::Unwritten,
            unwritten: matches!(create, Create::Unwritten | Create::Whole),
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
            let pl = self.block(ptr.addr[0], &exp)?;
            let off = slot * BlockPtr::SIZE;
            let child =
                BlockPtr::from_bytes(pl.get(off..off + BlockPtr::SIZE).ok_or(FsError::Corrupt)?)?;
            at = Parent::Ind {
                addr: ptr.addr[0],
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
        self.add_nsub(ino, false)?;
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

    fn add_nsub(&mut self, ino: u64, grow: bool) -> Result<(), FsError> {
        let mut d = self.inode(ino)?;
        let s = u64::from(self.geo.subs_per_block());
        d.nsub = if grow {
            d.nsub + s
        } else {
            d.nsub.checked_sub(s).ok_or(FsError::Corrupt)?
        };
        self.put_inode(ino, &d)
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
            if self.shared(ino, &p) {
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
        let a = p.addr[0];
        if level == 0 {
            if first < r.0 || first >= r.1 || *budget == 0 {
                return Ok(false);
            }
            *budget -= 1;
            self.release_ptr(ino, p)?;
            self.add_nsub(ino, false)?;
            return Ok(true);
        }
        let per = self.per_ind();
        let child_span = span(per as u64, level - 1).ok_or(FsError::TooBig)?;
        let exp = self.ind_expect(ino, gen_, level, first);
        let children = ind_ptrs(self.block(a, &exp)?, per)?;
        let mut left = 0;
        for (j, c) in children.iter().enumerate() {
            if c.is_hole() {
                continue;
            }
            let cf = first + j as u64 * child_span;
            let at = Parent::Ind {
                addr: a,
                level,
                first,
                slot: j,
            };
            if cf.saturating_add(child_span) <= r.0 || cf >= r.1 || *budget == 0 {
                left += 1;
                continue;
            }
            let mut c = *c;
            if level > 1 && self.shared(ino, &c) {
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
        self.release(ino, a, p.birth)?;
        self.add_nsub(ino, false)?;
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
        let Some((l, ..)) = self.next_mapped(ino, from)? else {
            return Ok(None);
        };
        let p = self.bmap(ino, l, Create::No)?.ok_or(FsError::Corrupt)?.ptr;
        Ok(Some((l, p)))
    }

    /// The first mapped logical block `>= from` of `ino` and its address,
    /// skipping holes a subtree at a time (`SEEK_DATA`, fiemap).
    /// The first mapped logical block at or after `from`: `(logical,
    /// address, unwritten)`.
    pub fn next_mapped(
        &mut self,
        ino: u64,
        from: u64,
    ) -> Result<Option<(u64, DiskAddr, bool)>, FsError> {
        let d = self.inode(ino)?;
        if d.flags & inode::iflags::INLINE_DATA != 0 {
            return Ok(None);
        }
        let per = self.per_ind() as u64;
        let tail = tail_ptr_count(self.geo.inode_size, d.xattr_len);
        let top_span = span(per, d.levels).ok_or(FsError::Corrupt)?;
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
            if let Some(m) = self.next_in_tree(ino, d.generation, &p, d.levels, first, from)? {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    fn next_in_tree(
        &mut self,
        ino: u64,
        gen_: u32,
        p: &BlockPtr,
        level: u8,
        first: u64,
        from: u64,
    ) -> Result<Option<(u64, DiskAddr, bool)>, FsError> {
        let a = p.addr[0];
        if level == 0 {
            let unwritten = p.flags & ptr_flags::UNWRITTEN != 0;
            return Ok((first >= from).then_some((first, a, unwritten)));
        }
        let per = self.per_ind();
        let child_span = span(per as u64, level - 1).ok_or(FsError::Corrupt)?;
        let exp = self.ind_expect(ino, gen_, level, first);
        let children = ind_ptrs(self.block(a, &exp)?, per)?;
        for (j, c) in children.iter().enumerate() {
            let cf = first + j as u64 * child_span;
            if c.is_hole() || cf.saturating_add(child_span) <= from {
                continue;
            }
            if let Some(m) = self.next_in_tree(ino, gen_, c, level - 1, cf, from)? {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }

    /// Every block the block map of `ino` references, with its level
    /// (0 = data, else indirect), in tree order (fsck).
    pub(crate) fn block_refs(&mut self, ino: u64) -> Result<Vec<(DiskAddr, u8)>, FsError> {
        let d = self.inode(ino)?;
        let mut out = Vec::new();
        if !d.xattr_blk.is_hole() {
            out.push((d.xattr_blk.addr[0], 0));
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

    fn refs_tree(
        &mut self,
        ino: u64,
        gen_: u32,
        p: &BlockPtr,
        level: u8,
        first: u64,
        out: &mut Vec<(DiskAddr, u8)>,
    ) -> Result<(), FsError> {
        // Every copy is referenced (§10.6).
        for (_, a) in p.replicas() {
            out.push((*a, level));
        }
        let a = p.addr[0];
        if level == 0 {
            return Ok(());
        }
        let per = self.per_ind();
        let child_span = span(per as u64, level - 1).ok_or(FsError::Corrupt)?;
        let exp = self.ind_expect(ino, gen_, level, first);
        let children = ind_ptrs(self.block(a, &exp)?, per)?;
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
                self.mapped_tree(
                    ino,
                    d.generation,
                    p.addr[0],
                    d.levels,
                    first,
                    (from, to),
                    &mut out,
                )?;
            }
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn mapped_tree(
        &mut self,
        ino: u64,
        gen_: u32,
        a: DiskAddr,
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
            self.mapped_tree(ino, gen_, c.addr[0], level - 1, cf, range, out)?;
        }
        Ok(())
    }
}

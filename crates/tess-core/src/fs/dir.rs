//! Directories with extendible hashing (§7.8).
//!
//! Every directory has at least one bucket block (logical block 0, depth
//! 0). A full bucket of depth `d` at logical block `b` splits into `b` and
//! `b + 2^d`, both of depth `d + 1`; the directory inode's `dir_max_depth`
//! is the largest depth present. Lookups probe from `dir_max_depth` down
//! and take the first existing block, whose header `level` is its depth.

use alloc::vec::Vec;

use tess_format::FormatError;
use tess_format::block::{BlockType, Expect};
use tess_format::dir::{
    DirBlock, DirBlockRef, InlineDir, InlineDirRef, KEY_SHIFT, MAX_DEPTH, MAX_NAME, bucket,
    bucket_block, cookie, cookie_pos, key, name_hash,
};
use tess_format::inode::DiskInode;

use super::bmap::Create;
use super::{Ctx, FsError};

/// One entry returned by `readdir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryOut {
    pub ino: u64,
    pub ftype: u8,
    /// Position to resume from after this entry.
    pub next: u64,
    pub name: Vec<u8>,
}

/// Bucket of a hash: logical block, depth, address.
struct Bucket {
    lb: u64,
    depth: u8,
    addr: tess_format::addr::BlockPtr,
}

pub fn check_name(name: &[u8]) -> Result<(), FsError> {
    if name.is_empty() || name.contains(&b'/') || name.contains(&0) || name == b"." || name == b".."
    {
        return Err(FsError::Inval);
    }
    if name.len() > MAX_NAME {
        return Err(FsError::NameTooLong);
    }
    Ok(())
}

impl<L: crate::sync::LockBackend> Ctx<'_, L> {
    fn dir_expect(&self, dir: u64, d: &DiskInode, lb: u64) -> Expect {
        self.expect(BlockType::Dir, dir, d.generation, lb)
    }

    pub fn dir_inode(&mut self, dir: u64) -> Result<DiskInode, FsError> {
        let d = self.inode(dir)?;
        if !d.is_dir() {
            return Err(FsError::NotDir);
        }
        Ok(d)
    }

    fn bucket(&mut self, dir: u64, d: &DiskInode, hash: u64) -> Result<Bucket, FsError> {
        for depth in (0..=d.dir_max_depth).rev() {
            let lb = bucket_block(hash, depth);
            if let Some(m) = self.bmap(dir, lb, Create::No)? {
                let exp = self.dir_expect(dir, d, lb);
                let (level, _) = self.block_level(&m.ptr, &exp)?;
                if level > depth || bucket_block(hash, level) != lb {
                    return Err(FsError::Corrupt);
                }
                return Ok(Bucket {
                    lb,
                    depth: level,
                    addr: m.ptr,
                });
            }
        }
        Err(FsError::Corrupt)
    }

    /// The bucket of `hash`, made private first if a snapshot shares it
    /// (§16.1): for changing it.
    fn bucket_mut(&mut self, dir: u64, d: &DiskInode, hash: u64) -> Result<Bucket, FsError> {
        let b = self.bucket(dir, d, hash)?;
        if !self.geo.snap_any() {
            return Ok(b);
        }
        self.cow_path(dir, b.lb, true)?;
        let d = self.dir_inode(dir)?;
        self.bucket(dir, &d, hash)
    }

    /// Create the first bucket of a new directory.
    pub fn dir_init(&mut self, dir: u64) -> Result<(), FsError> {
        let mut d = self.inode(dir)?;
        if self.has_dir_inline && dir >= super::geo::sysino::FIRST_USER {
            let cap = tess_format::inode::inline_capacity(self.geo.inode_size, d.xattr_len);
            d.flags |= tess_format::inode::iflags::INLINE_DATA;
            d.size = 0;
            d.levels = 0;
            d.dir_max_depth = 0;
            self.put_inode(dir, &d)?;
            let rec = self.rec_mut(dir)?;
            let tail = tess_format::inode::tail_mut(rec)?;
            tail.get_mut(..cap).ok_or(FsError::Corrupt)?.fill(0);
            tess_format::inode::reseal_record(rec)?;
            return Ok(());
        }
        let a = self
            .bmap(dir, 0, Create::Meta)?
            .ok_or(FsError::Corrupt)?
            .ptr;
        let exp = self.dir_expect(dir, &d, 0);
        self.new_block(&a, &exp, 0, |pl| {
            DirBlock::init(pl)?;
            Ok(())
        })
    }

    /// Save an `INLINE_DATA` directory's bytes and clear `INLINE_DATA` on the
    /// inode record so [`Self::spill_inline_dir`] can allocate block 0 without
    /// holding `DiskInode` locals on the stack across `bmap`.
    #[inline(never)]
    fn clear_inline_dir(&mut self, dir: u64) -> Result<Option<Vec<u8>>, FsError> {
        let (saved, spill_xattr) = {
            let d = self.dir_inode(dir)?;
            if d.flags & tess_format::inode::iflags::INLINE_DATA == 0 {
                return Ok(None);
            }
            self.need(
                tess_proto::types::TokenKey::InodeObj { ino: dir },
                tess_proto::types::Mode::Xw,
            )?;
            let saved = tess_format::inode::inline_data(self.rec(dir)?, &d)?.to_vec();
            let spill_xattr = d.xattr_len > 0
                && tess_format::inode::tail_ptr_count(self.geo.inode_size, d.xattr_len) < 2;
            (saved, spill_xattr)
        };
        let xlist = if spill_xattr {
            Some(self.xattrs(dir)?.1)
        } else {
            None
        };
        let ctime = {
            let mut d_tmp = self.inode(dir)?;
            let cap = tess_format::inode::inline_capacity(self.geo.inode_size, d_tmp.xattr_len);
            d_tmp.flags &= !tess_format::inode::iflags::INLINE_DATA;
            d_tmp.size = 0;
            d_tmp.levels = 0;
            d_tmp.dir_max_depth = 0;
            self.put_inode(dir, &d_tmp)?;
            let rec = self.rec_mut(dir)?;
            let tail = tess_format::inode::tail_mut(rec)?;
            tail.get_mut(..cap).ok_or(FsError::Corrupt)?.fill(0);
            tess_format::inode::reseal_record(rec)?;
            d_tmp.ctime
        };
        if let Some(xlist) = xlist {
            self.put_xattrs(dir, &xlist, ctime)?;
        }
        Ok(Some(saved))
    }

    #[inline(never)]
    fn write_spilled_dir_block(
        &mut self,
        dir: u64,
        a: &tess_format::addr::BlockPtr,
        saved: &[u8],
    ) -> Result<(), FsError> {
        let d2 = self.inode(dir)?;
        let exp = self.dir_expect(dir, &d2, 0);
        self.new_block(a, &exp, 0, |pl| {
            InlineDirRef::new(saved)?.spill_into_block(pl)?;
            Ok(())
        })
    }

    /// Spill an `INLINE_DATA` directory's entries into logical block 0 (`depth = 0`, §7.8).
    #[inline(never)]
    fn spill_inline_dir(&mut self, dir: u64) -> Result<(), FsError> {
        let Some(saved) = self.clear_inline_dir(dir)? else {
            return Ok(());
        };
        let a = self
            .bmap(dir, 0, Create::Meta)?
            .ok_or(FsError::Corrupt)?
            .ptr;
        self.write_spilled_dir_block(dir, &a, &saved)
    }

    pub fn dir_lookup(&mut self, dir: u64, name: &[u8]) -> Result<Option<(u64, u8)>, FsError> {
        // A fileset snapshot shows another space's directory empty (§16.1).
        if self.view_hides(dir)? {
            return Ok(None);
        }
        let d = self.dir_inode(dir)?;
        let h = name_hash(&self.geo.hash_salt, name);
        if d.flags & tess_format::inode::iflags::INLINE_DATA != 0 {
            if self.view.is_none() {
                self.need(
                    tess_proto::types::TokenKey::InodeObj { ino: dir },
                    tess_proto::types::Mode::Ro,
                )?;
            }
            let raw = tess_format::inode::inline_data(self.rec(dir)?, &d)?;
            let v = InlineDirRef::new(raw)?;
            return Ok(v.find(h, name)?.map(|e| (e.ino, e.ftype)));
        }
        let b = self.bucket(dir, &d, h)?;
        let exp = self.dir_expect(dir, &d, b.lb);
        let blk = DirBlockRef::new(self.block(&b.addr, &exp)?)?;
        match blk.find(h, name)? {
            Some(i) => {
                let e = blk.entry(i)?;
                Ok(Some((e.ino, e.ftype)))
            }
            None => Ok(None),
        }
    }

    /// Try inserting into an `INLINE_DATA` directory: `Some(true)` inserted in place,
    /// `Some(false)` full (caller must spill), `None` already block-hashed.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn try_insert_inline_dir(
        &mut self,
        dir: u64,
        h: u64,
        name: &[u8],
        ino: u64,
        igen: u32,
        ftype: u8,
    ) -> Result<Option<bool>, FsError> {
        if self.dir_inode(dir)?.flags & tess_format::inode::iflags::INLINE_DATA == 0 {
            return Ok(None);
        }
        self.need(
            tess_proto::types::TokenKey::InodeObj { ino: dir },
            tess_proto::types::Mode::Xw,
        )?;
        self.rec_for_change(dir)?;
        let mut d = self.dir_inode(dir)?;
        let cap = tess_format::inode::inline_capacity(self.geo.inode_size, d.xattr_len);
        let used = usize::try_from(d.size).map_err(|_| FsError::Corrupt)?;
        let inserted = {
            let rec = self.rec_mut(dir)?;
            let tail = tess_format::inode::tail_mut(rec)?;
            let res = InlineDir::insert_in_place(tail, used, cap, ino, igen, h, ftype, name)?;
            if res.is_some() {
                tess_format::inode::reseal_record(rec)?;
            }
            res
        };
        if let Some((_, new_used)) = inserted {
            d.size = new_used as u64;
            self.put_inode(dir, &d)?;
            return Ok(Some(true));
        }
        Ok(Some(false))
    }

    /// One insert attempt into a hashed directory bucket: `None` inserted,
    /// `Some((gen, bucket))` when the bucket is full and must split.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn try_insert_hashed_dir(
        &mut self,
        dir: u64,
        h: u64,
        name: &[u8],
        ino: u64,
        igen: u32,
        ftype: u8,
    ) -> Result<Option<(u32, Bucket)>, FsError> {
        let b = {
            let d = self.dir_inode(dir)?;
            self.bucket_mut(dir, &d, h)?
        };
        let d = self.dir_inode(dir)?;
        let exp = self.dir_expect(dir, &d, b.lb);
        let r = self.block_mut(&b.addr, &exp, |pl| {
            let mut blk = DirBlock::new(pl)?;
            if !blk.fits(name.len()) {
                return Ok(false);
            }
            match blk.insert(ino, igen, h, ftype, name) {
                Err(FormatError::NoSpace) => {
                    blk.compact()?;
                    blk.insert(ino, igen, h, ftype, name)?;
                }
                r => {
                    r?;
                }
            }
            Ok(true)
        })?;
        if r {
            Ok(None)
        } else {
            Ok(Some((d.generation, b)))
        }
    }

    #[inline(never)]
    pub fn dir_insert(
        &mut self,
        dir: u64,
        name: &[u8],
        ino: u64,
        igen: u32,
        ftype: u8,
    ) -> Result<(), FsError> {
        let h = name_hash(&self.geo.hash_salt, name);
        match self.try_insert_inline_dir(dir, h, name, ino, igen, ftype)? {
            Some(true) => return Ok(()),
            Some(false) => self.spill_inline_dir(dir)?,
            None => {}
        }
        loop {
            let Some((d_gen, b)) = self.try_insert_hashed_dir(dir, h, name, ino, igen, ftype)?
            else {
                return Ok(());
            };
            self.dir_split(dir, d_gen, &b)?;
        }
    }

    #[inline(never)]
    fn dir_split_finish(
        &mut self,
        dir: u64,
        d_gen: u32,
        b: &Bucket,
        lb2: u64,
        a2: &tess_format::addr::BlockPtr,
    ) -> Result<(), FsError> {
        let exp = self.expect(BlockType::Dir, dir, d_gen, b.lb);
        let mut moved = Vec::new();
        let depth = b.depth;
        self.block_mut_hdr(&b.addr, &exp, |hdr, pl| {
            moved = alloc::vec![0u8; pl.len()];
            let mut dst = DirBlock::init(&mut moved)?;
            DirBlock::new(pl)?.split_into(&mut dst, depth)?;
            hdr.level = depth + 1;
            Ok(())
        })?;
        // `bmap` may have changed the inode (nsub); re-read it.
        let mut d2 = self.inode(dir)?;
        let exp2 = self.dir_expect(dir, &d2, lb2);
        self.new_block(a2, &exp2, depth + 1, |pl| {
            pl.get_mut(..moved.len())
                .ok_or(FsError::Corrupt)?
                .copy_from_slice(&moved);
            Ok(())
        })?;
        if depth + 1 > d2.dir_max_depth {
            d2.dir_max_depth = depth + 1;
            self.put_inode(dir, &d2)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn dir_split(&mut self, dir: u64, d_gen: u32, b: &Bucket) -> Result<(), FsError> {
        if b.depth >= MAX_DEPTH {
            return Err(FsError::NoSpace);
        }
        let lb2 = b.lb + (1u64 << b.depth);
        let a2 = self
            .bmap(dir, lb2, Create::Meta)?
            .ok_or(FsError::Corrupt)?
            .ptr;
        self.dir_split_finish(dir, d_gen, b, lb2, &a2)
    }

    #[inline(never)]
    fn remove_dir_entry(&mut self, dir: u64, h: u64, name: &[u8]) -> Result<(u64, bool), FsError> {
        let d = self.dir_inode(dir)?;
        if d.flags & tess_format::inode::iflags::INLINE_DATA != 0 {
            self.need(
                tess_proto::types::TokenKey::InodeObj { ino: dir },
                tess_proto::types::Mode::Xw,
            )?;
            self.rec_for_change(dir)?;
            let mut d = self.dir_inode(dir)?;
            let cap = tess_format::inode::inline_capacity(self.geo.inode_size, d.xattr_len);
            let used = usize::try_from(d.size).map_err(|_| FsError::Corrupt)?;
            let (ino, new_used) = {
                let rec = self.rec_mut(dir)?;
                let tail = tess_format::inode::tail_mut(rec)?;
                let (ino, _, new_used) = InlineDir::remove_in_place(tail, used, cap, h, name)?;
                tess_format::inode::reseal_record(rec)?;
                (ino, new_used)
            };
            d.size = new_used as u64;
            self.put_inode(dir, &d)?;
            return Ok((ino, true));
        }
        let b = self.bucket_mut(dir, &d, h)?;
        let d = self.dir_inode(dir)?;
        let exp = self.dir_expect(dir, &d, b.lb);
        let ino = self.block_mut(&b.addr, &exp, |pl| {
            let (ino, _) = DirBlock::new(pl)?.remove(h, name)?;
            Ok(ino)
        })?;
        Ok((ino, false))
    }

    /// Remove `name`; returns the inode it referenced.
    #[inline(never)]
    pub fn dir_remove(&mut self, dir: u64, name: &[u8]) -> Result<u64, FsError> {
        let h = name_hash(&self.geo.hash_salt, name);
        let (ino, was_inline) = self.remove_dir_entry(dir, h, name)?;
        if !was_inline {
            self.dir_merge(dir, h)?;
        }
        Ok(ino)
    }

    /// Whether bucket `b` alone fills more than half its block.
    #[inline(never)]
    fn over_half(&mut self, dir: u64, d: &DiskInode, b: &Bucket) -> Result<bool, FsError> {
        let exp = self.dir_expect(dir, d, b.lb);
        let pl = self.block(&b.addr, &exp)?;
        Ok(DirBlockRef::new(pl)?.used_bytes() > pl.len() / 2)
    }

    /// Merge the bucket of `hash` with its buddy into the lower block, returning
    /// the upper block number to free so `free_range` runs without the merge
    /// locals on the stack.
    #[inline(never)]
    fn dir_merge_step(&mut self, dir: u64, hash: u64) -> Result<Option<u64>, FsError> {
        let d = self.dir_inode(dir)?;
        let b = self.bucket(dir, &d, hash)?;
        if b.depth == 0 {
            return Ok(None);
        }
        // Most removes leave the bucket more than half full: then
        // there is nothing to merge, and no need to read its buddy.
        if self.over_half(dir, &d, &b)? {
            return Ok(None);
        }
        let half = 1u64 << (b.depth - 1);
        let (lower, upper) = (b.lb & !half, b.lb | half);
        let Some(lm) = self.bmap(dir, lower, Create::No)? else {
            return Ok(None);
        };
        let Some(um) = self.bmap(dir, upper, Create::No)? else {
            return Ok(None);
        };
        let (lexp, uexp) = (
            self.dir_expect(dir, &d, lower),
            self.dir_expect(dir, &d, upper),
        );
        // The buddy may have split further: then they cannot merge.
        let (ll, lpl) = self.block_level(&lm.ptr, &lexp)?;
        let lused = DirBlockRef::new(lpl)?.used_bytes();
        let cap = lpl.len();
        let (ul, upl) = self.block_level(&um.ptr, &uexp)?;
        if ll != b.depth || ul != b.depth {
            return Ok(None);
        }
        if lused + DirBlockRef::new(upl)?.used_bytes() > cap / 2 {
            return Ok(None);
        }
        let upl = upl.to_vec();
        let src = DirBlockRef::new(&upl)?;
        let depth = b.depth - 1;
        self.block_mut_hdr(&lm.ptr, &lexp, |hdr, pl| {
            let mut blk = DirBlock::new(pl)?;
            blk.merge_from(&src)?;
            hdr.level = depth;
            Ok(())
        })?;
        Ok(Some(upper))
    }

    /// After a removal: while the bucket of `hash` and its buddy (same
    /// depth) together fill at most half a block, fold them into the lower
    /// one and free the upper one, so a directory that shrinks gives its
    /// blocks back (§7.8). Not while a snapshot may share the blocks.
    #[inline(never)]
    fn dir_merge(&mut self, dir: u64, hash: u64) -> Result<(), FsError> {
        if self.geo.snap_any() {
            return Ok(());
        }
        while let Some(upper) = self.dir_merge_step(dir, hash)? {
            self.free_range(dir, upper, upper + 1)?;
        }
        Ok(())
    }

    /// Entries from position `pos` (as returned in `next`, or 0..=2 for the
    /// start) in cookie order, at most `max`. The second value is true when
    /// the end of the directory was reached.
    pub fn dir_read(
        &mut self,
        dir: u64,
        pos: u64,
        max: usize,
    ) -> Result<(Vec<DirEntryOut>, bool), FsError> {
        // A fileset snapshot shows another space's directory empty (§16.1).
        if self.view_hides(dir)? {
            return Ok((Vec::new(), true));
        }
        let d = self.dir_inode(dir)?;
        let (mut k, mut coll) = cookie_pos(pos).unwrap_or((0, 0));
        let mut out = Vec::new();
        if d.flags & tess_format::inode::iflags::INLINE_DATA != 0 {
            if self.view.is_none() {
                self.need(
                    tess_proto::types::TokenKey::InodeObj { ino: dir },
                    tess_proto::types::Mode::Ro,
                )?;
            }
            let raw = tess_format::inode::inline_data(self.rec(dir)?, &d)?;
            let v = InlineDirRef::new(raw)?;
            let mut off = 0usize;
            while let Some((e, next_off)) = v.next_at(off)? {
                off = next_off;
                if (key(e.hash), e.coll) < (k, coll) {
                    continue;
                }
                if out.len() >= max {
                    return Ok((out, false));
                }
                out.push(DirEntryOut {
                    ino: e.ino,
                    ftype: e.ftype,
                    next: cookie(e.hash, e.coll) + 1,
                    name: e.name.to_vec(),
                });
            }
            return Ok((out, true));
        }
        loop {
            let h = k << KEY_SHIFT;
            let b = self.bucket(dir, &d, h)?;
            let exp = self.dir_expect(dir, &d, b.lb);
            let blk = DirBlockRef::new(self.block(&b.addr, &exp)?)?;
            for i in blk.lower_bound(k, coll)?..blk.count() {
                if out.len() >= max {
                    return Ok((out, false));
                }
                let e = blk.entry(i)?;
                out.push(DirEntryOut {
                    ino: e.ino,
                    ftype: e.ftype,
                    next: cookie(e.hash, e.coll) + 1,
                    name: e.name.to_vec(),
                });
            }
            if b.depth == 0 {
                return Ok((out, true));
            }
            let p = bucket(h, b.depth);
            if p + 1 >= (1u64 << b.depth) {
                return Ok((out, true));
            }
            k = key((p + 1) << (64 - u32::from(b.depth)));
            coll = 0;
        }
    }

    pub fn dir_is_empty(&mut self, dir: u64) -> Result<bool, FsError> {
        Ok(self.dir_read(dir, 0, 1)?.0.is_empty())
    }

    /// Inode numbers of entries in `dir` whose directory blocks are already in
    /// `self.cache` (at most `limit`), without queuing reads or requesting
    /// tokens (§9.8).
    pub fn dir_cached_inos(&mut self, dir: u64, limit: usize) -> Vec<u64> {
        self.dir_cached_entries(dir, limit)
            .into_iter()
            .map(|(ino, _)| ino)
            .collect()
    }

    /// Collect `(ino, ftype)` pairs from `dir`'s inline tail or `Dir` blocks
    /// already resident in `self.cache` (at most `limit`), without queuing
    /// reads or requesting tokens (§9.3, §9.8, §11.5).
    pub fn dir_cached_entries(&mut self, dir: u64, limit: usize) -> Vec<(u64, u8)> {
        let mut out = Vec::new();
        if limit == 0 || self.view.is_some() {
            return out;
        }
        let ipb = self.geo.inodes_per_block();
        let dir_unit = self.geo.rec_unit(dir);
        if !self.locks.covers(
            &tess_proto::types::TokenKey::InodeObj { ino: dir },
            tess_proto::types::Mode::Ro,
        ) || !self.locks.covers(
            &tess_proto::types::TokenKey::InodeRec { unit: dir_unit },
            tess_proto::types::Mode::Ro,
        ) || (dir >= ipb
            && (!self.cache.ifile_contains(dir / ipb)
                || !self.locks.covers(
                    &tess_proto::types::TokenKey::InodeObj {
                        ino: super::geo::sysino::INODE_FILE,
                    },
                    tess_proto::types::Mode::Ro,
                )))
        {
            return out;
        }
        let Ok((rloc, _)) = self.inode_loc(dir) else {
            return out;
        };
        if !self.cache.contains(rloc) {
            return out;
        }
        let Ok(d) = self.dir_inode(dir) else {
            return out;
        };
        if d.flags & tess_format::inode::iflags::INLINE_DATA != 0 {
            let Ok(rec) = self.live_rec(dir) else {
                return out;
            };
            let Ok(raw) = tess_format::inode::inline_data(rec, &d) else {
                return out;
            };
            let Ok(v) = InlineDirRef::new(raw) else {
                return out;
            };
            let mut off = 0usize;
            while let Ok(Some((e, next_off))) = v.next_at(off) {
                off = next_off;
                out.push((e.ino, e.ftype));
                if out.len() >= limit {
                    break;
                }
            }
            return out;
        }
        if d.levels != 0 {
            return out;
        }
        let n_ptrs = tess_format::inode::tail_ptr_count(self.geo.inode_size, d.xattr_len);
        for i in 0..n_ptrs {
            let Ok(rec) = self.live_rec(dir) else { break };
            let Ok(ptr) = tess_format::inode::tail_ptr(rec, d.xattr_len, i) else {
                break;
            };
            if ptr.is_hole() {
                continue;
            }
            let Ok(loc) = self.loc(ptr.addr[0]) else {
                continue;
            };
            if !self.cache.contains(loc) {
                continue;
            }
            let exp = self.dir_expect(dir, &d, i as u64);
            let Ok(pl) = self.block(&ptr, &exp) else {
                continue;
            };
            let Ok(blk) = DirBlockRef::new(pl) else {
                continue;
            };
            for j in 0..blk.count() {
                let Ok(e) = blk.entry(j) else { break };
                out.push((e.ino, e.ftype));
                if out.len() >= limit {
                    return out;
                }
            }
        }
        out
    }
}

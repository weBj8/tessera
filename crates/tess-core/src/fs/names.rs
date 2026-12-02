//! Namespace operations beyond create/unlink: rename, hard links and
//! symbolic links (§11.2, §11.2).

use alloc::vec::Vec;

use tess_format::dir::ftype;
use tess_format::inode::{self, DiskInode, Ts, iflags, mode};

use super::bmap::Create;
use super::cache::Loc;
use super::dir::check_name;
use super::geo::sysino;
use super::ops::{Attr, Fs, attr};
use super::{Ctx, FsError, ftype_of};

/// `rename` flags (same values as Linux).
pub mod rename_flags {
    pub const NOREPLACE: u32 = 1;
    pub const EXCHANGE: u32 = 2;
    pub const WHITEOUT: u32 = 4;
}

/// Largest link count of a non-directory (`EMLINK` beyond).
pub const MAX_LINKS: u32 = 65_000;

/// Longest symlink target (`PATH_MAX - 1`).
pub const MAX_SYMLINK: usize = 4095;

/// Alignment of the data written for a symlink target that does not fit
/// inline (disk sector granularity of the embedder).
pub(crate) const SYMLINK_IO_ALIGN: usize = 4096;

/// Owner of a new symbolic link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NewLink {
    pub uid: u32,
    pub gid: u32,
    /// The node it is made for, as [`crate::fs::NewInode::for_slot`].
    pub for_slot: Option<u16>,
}

/// Result of [`Fs::rename`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Renamed {
    /// The inode that was replaced at the destination, with its new link
    /// count (freed by the caller once unused and `nlink == 0`).
    pub victim: Option<Attr>,
}

impl<L: crate::sync::LockBackend> Ctx<'_, L> {
    /// Update a directory after a change of its entries: times, change
    /// count and link count (`+1`/`-1` for a subdirectory moved in/out).
    pub(super) fn touch_dir(&mut self, dir: u64, nlink_delta: i32, now: Ts) -> Result<(), FsError> {
        let mut p = self.inode(dir)?;
        p.nlink = p
            .nlink
            .checked_add_signed(nlink_delta)
            .ok_or(FsError::Corrupt)?;
        p.mtime = now;
        p.ctime = super::mono_ctime(p.ctime, now);
        p.change_count += 1;
        self.put_inode(dir, &p)
    }

    /// `Inval` if `dir` is `ancestor` or lies below it. Walks the parent
    /// hints up to the root (§11.2); the metadata token excludes concurrent
    /// renames that could make the walk race.
    fn check_not_below(&mut self, dir: u64, ancestor: u64) -> Result<(), FsError> {
        let mut p = dir;
        for _ in 0..4096 {
            if p == ancestor {
                return Err(FsError::Inval);
            }
            if p == sysino::ROOT {
                return Ok(());
            }
            let next = self.dir_inode(p)?.parent_hint;
            if next == p {
                return Ok(());
            }
            p = next;
        }
        Err(FsError::Corrupt)
    }

    /// Replace the entry `name` of `dir` with `ino`.
    #[inline(never)]
    fn dir_set(
        &mut self,
        dir: u64,
        name: &[u8],
        ino: u64,
        gen_: u32,
        mode: u32,
    ) -> Result<(), FsError> {
        self.dir_remove(dir, name)?;
        self.dir_insert(dir, name, ino, gen_, ftype_of(mode))
    }

    #[inline(never)]
    fn check_rename_dirs(&mut self, sdir: u64, ddir: u64) -> Result<(), FsError> {
        let sd = self.dir_inode(sdir)?;
        let dd = self.dir_inode(ddir)?;
        // Names never move across filesets (§16.2).
        if sd.fileset != dd.fileset {
            return Err(FsError::Xdev);
        }
        Ok(())
    }

    #[inline(never)]
    fn rename_source_meta(&mut self, sino: u64, sft: u8) -> Result<(u32, u32, bool), FsError> {
        let s = self.inode(sino)?;
        if sft != ftype_of(s.mode) && sft != ftype::UNKNOWN {
            return Err(FsError::Corrupt);
        }
        Ok((s.mode, s.generation, s.is_dir()))
    }

    #[inline(never)]
    fn rename_victim_prepare(
        &mut self,
        s_is_dir: bool,
        tino: u64,
        sdir: u64,
        ddir: u64,
        sino: u64,
        now: Ts,
    ) -> Result<Attr, FsError> {
        let mut t = self.inode(tino)?;
        match (s_is_dir, t.is_dir()) {
            (true, false) => return Err(FsError::NotDir),
            (false, true) => return Err(FsError::IsDir),
            (true, true) if !self.dir_is_empty(tino)? => return Err(FsError::NotEmpty),
            _ => {}
        }
        if t.flags & iflags::FSET_ROOT != 0 {
            return Err(FsError::Busy);
        }
        if s_is_dir && sdir != ddir {
            self.check_not_below(ddir, sino)?;
        }
        // The victim loses its name; a replaced directory loses the `..`
        // link it held on `ddir` as well.
        let t_is_dir = t.is_dir();
        t.nlink = if t_is_dir {
            0
        } else {
            t.nlink.saturating_sub(1)
        };
        t.ctime = super::mono_ctime(t.ctime, now);
        self.put_inode(tino, &t)?;
        if t.nlink == 0 {
            self.set_orphan(tino, true)?;
            t = self.inode(tino)?;
        }
        if t_is_dir {
            self.touch_dir(ddir, -1, now)?;
        }
        Ok(attr(tino, &t, self.geo))
    }

    /// Probe all independent cold metadata blocks needed by `rename` in one
    /// pass so a cold-cache `rename` fetches them in parallel (§9.5, C5).
    #[inline(never)]
    fn prefetch_cold_rename(
        &mut self,
        sdir: u64,
        sname: &[u8],
        ddir: u64,
        dname: &[u8],
    ) -> Result<(), FsError> {
        let mut need = false;
        let ifile_ok = match self.inode(sysino::INODE_FILE) {
            Ok(_) => true,
            Err(FsError::Need) => {
                need = true;
                false
            }
            Err(_) => false,
        };
        if ifile_ok {
            let sdir_ok = match self.inode(sdir) {
                Ok(_) => true,
                Err(FsError::Need) => {
                    need = true;
                    false
                }
                Err(_) => false,
            };
            let ddir_ok = if ddir == sdir {
                sdir_ok
            } else {
                match self.inode(ddir) {
                    Ok(_) => true,
                    Err(FsError::Need) => {
                        need = true;
                        false
                    }
                    Err(_) => false,
                }
            };
            if sdir_ok {
                match self.dir_lookup(sdir, sname) {
                    Ok(Some((sino, _))) => {
                        if matches!(self.inode(sino), Err(FsError::Need)) {
                            need = true;
                        }
                    }
                    Err(FsError::Need) => need = true,
                    _ => {}
                }
            }
            if ddir_ok {
                match self.dir_lookup(ddir, dname) {
                    Ok(Some((tino, _))) => {
                        if matches!(self.inode(tino), Err(FsError::Need)) {
                            need = true;
                        }
                    }
                    Err(FsError::Need) => need = true,
                    _ => {}
                }
            }
        }
        if need {
            return Err(FsError::Need);
        }
        Ok(())
    }

    #[inline(never)]
    fn rename(
        &mut self,
        sdir: u64,
        sname: &[u8],
        ddir: u64,
        dname: &[u8],
        flags: u32,
        now: Ts,
    ) -> Result<(Renamed, u64, u64), FsError> {
        self.prefetch_cold_rename(sdir, sname, ddir, dname)?;
        self.check_rename_dirs(sdir, ddir)?;
        let (sino, sft) = self.dir_lookup(sdir, sname)?.ok_or(FsError::NoEnt)?;
        let target = self.dir_lookup(ddir, dname)?;
        let exchange = flags & rename_flags::EXCHANGE != 0;
        if exchange && target.is_none() {
            return Err(FsError::NoEnt);
        }
        if flags & rename_flags::NOREPLACE != 0 && target.is_some() {
            return Err(FsError::Exist);
        }
        let (smode, sgen, s_is_dir) = self.rename_source_meta(sino, sft)?;
        let Some((tino, _)) = target else {
            // Plain move to a free name.
            if s_is_dir && sdir != ddir {
                self.check_not_below(ddir, sino)?;
            }
            self.dir_remove(sdir, sname)?;
            self.dir_insert(ddir, dname, sino, sgen, ftype_of(smode))?;
            self.moved(sino, sdir, ddir, now)?;
            return Ok((Renamed::default(), sino, 0));
        };
        if tino == sino {
            // Both names are links to one inode: nothing to do (POSIX).
            return Ok((Renamed::default(), sino, 0));
        }
        if exchange {
            let (tmode, tgen, t_is_dir) = {
                let t = self.inode(tino)?;
                (t.mode, t.generation, t.is_dir())
            };
            if sdir != ddir {
                if s_is_dir {
                    self.check_not_below(ddir, sino)?;
                }
                if t_is_dir {
                    self.check_not_below(sdir, tino)?;
                }
            }
            self.dir_set(sdir, sname, tino, tgen, tmode)?;
            self.dir_set(ddir, dname, sino, sgen, smode)?;
            self.moved(sino, sdir, ddir, now)?;
            self.moved(tino, ddir, sdir, now)?;
            return Ok((Renamed::default(), sino, tino));
        }
        let victim = self.rename_victim_prepare(s_is_dir, tino, sdir, ddir, sino, now)?;
        let v_ino = victim.ino;
        self.dir_remove(sdir, sname)?;
        self.dir_set(ddir, dname, sino, sgen, smode)?;
        self.moved(sino, sdir, ddir, now)?;
        Ok((
            Renamed {
                victim: Some(victim),
            },
            sino,
            v_ino,
        ))
    }

    /// `ino` left `from` for `to`: fix parent links and times.
    #[inline(never)]
    fn moved(&mut self, ino: u64, from: u64, to: u64, now: Ts) -> Result<(), FsError> {
        let mut d2 = self.inode(ino)?;
        if d2.is_dir() && from != to {
            d2.parent_hint = to;
            self.touch_dir(from, -1, now)?;
            self.touch_dir(to, 1, now)?;
        } else {
            self.touch_dir(from, 0, now)?;
            if from != to {
                self.touch_dir(to, 0, now)?;
            }
        }
        d2.ctime = super::mono_ctime(d2.ctime, now);
        d2.change_count += 1;
        self.put_inode(ino, &d2)?;
        Ok(())
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    fn do_rename(
        c: &mut Ctx<'_, L>,
        sdir: u64,
        sname: &[u8],
        ddir: u64,
        dname: &[u8],
        flags: u32,
        now: Ts,
    ) -> Result<(Renamed, u64, u64), FsError> {
        let (r, moved_ino, other_ino) = c.rename(
            sdir,
            sname,
            ddir,
            dname,
            flags & !rename_flags::WHITEOUT,
            now,
        )?;
        if flags & rename_flags::WHITEOUT != 0 {
            let src = c.inode(sdir)?;
            let n = crate::fs::NewInode {
                mode: mode::S_IFCHR,
                uid: whiteout_owner(&src).0,
                gid: whiteout_owner(&src).1,
                rdev: 0,
                for_slot: None,
            };
            super::ops::create_in(c, sdir, sname, n, now, 0)?;
        }
        Ok((r, moved_ino, other_ino))
    }

    /// Rename `sname` in `sdir` to `dname` in `ddir` (`rename_flags`).
    pub fn rename(
        &mut self,
        sdir: u64,
        sname: &[u8],
        ddir: u64,
        dname: &[u8],
        flags: u32,
        now: Ts,
    ) -> Result<Renamed, FsError> {
        self.ready()?;
        check_name(sname)?;
        check_name(dname)?;
        let all = rename_flags::NOREPLACE | rename_flags::EXCHANGE | rename_flags::WHITEOUT;
        if flags & !all != 0
            || flags & rename_flags::EXCHANGE != 0
                && flags & (rename_flags::NOREPLACE | rename_flags::WHITEOUT) != 0
        {
            return Err(FsError::Inval);
        }
        let dedup = self.miss.pending_dedup;
        let level15 = self.level15_allowed;
        let log_blocks = self.dedup_log_blocks();
        let r = self.run(|c| {
            let (r, moved_ino, other_ino) =
                Self::do_rename(c, sdir, sname, ddir, dname, flags, now)?;
            let extra = if other_ino != 0 {
                tess_proto::msg::dir_reply_flags::OTHER
            } else {
                0
            };
            c.record_dedup(
                level15, log_blocks, dedup, sdir, moved_ino, other_ino, extra,
            )?;
            Ok(r)
        })?;
        self.miss.pending_dedup = None;
        Ok(r)
    }

    /// Concurrent [`Fs::rename`] running on `&self` with caller-local `op`.
    #[allow(clippy::too_many_arguments)]
    pub fn rename_concurrent(
        &self,
        op: &mut super::OpCtx,
        sdir: u64,
        sname: &[u8],
        ddir: u64,
        dname: &[u8],
        flags: u32,
        now: Ts,
    ) -> Result<Renamed, FsError> {
        self.ready()?;
        check_name(sname)?;
        check_name(dname)?;
        let all = rename_flags::NOREPLACE | rename_flags::EXCHANGE | rename_flags::WHITEOUT;
        if flags & !all != 0
            || flags & rename_flags::EXCHANGE != 0
                && flags & (rename_flags::NOREPLACE | rename_flags::WHITEOUT) != 0
        {
            return Err(FsError::Inval);
        }
        let dedup = op.dedup;
        let level15 = self.level15_allowed;
        let log_blocks = self.dedup_log_blocks();
        self.run_concurrent(op, true, false, |c| {
            let (r, moved_ino, other_ino) =
                Self::do_rename(c, sdir, sname, ddir, dname, flags, now)?;
            let extra = if other_ino != 0 {
                tess_proto::msg::dir_reply_flags::OTHER
            } else {
                0
            };
            c.record_dedup(
                level15, log_blocks, dedup, sdir, moved_ino, other_ino, extra,
            )?;
            Ok(r)
        })
    }

    fn do_link(
        c: &mut Ctx<'_, L>,
        ino: u64,
        ddir: u64,
        dname: &[u8],
        now: Ts,
    ) -> Result<Attr, FsError> {
        let dd = c.dir_inode(ddir)?;
        let mut d = c.inode(ino)?;
        if d.is_dir() {
            return Err(FsError::Perm);
        }
        if d.fileset != dd.fileset {
            return Err(FsError::Xdev);
        }
        if d.nlink >= MAX_LINKS {
            return Err(FsError::TooManyLinks);
        }
        if c.dir_lookup(ddir, dname)?.is_some() {
            return Err(FsError::Exist);
        }
        c.dir_insert(ddir, dname, ino, d.generation, ftype_of(d.mode))?;
        c.touch_dir(ddir, 0, now)?;
        d = c.inode(ino)?;
        if d.nlink == 0 {
            c.set_orphan(ino, false)?;
            d = c.inode(ino)?;
        }
        d.nlink += 1;
        d.ctime = super::mono_ctime(d.ctime, now);
        d.change_count += 1;
        c.put_inode(ino, &d)?;
        Ok(attr(ino, &d, c.geo))
    }

    /// Add the name `dname` in `ddir` for the existing inode `ino`.
    pub fn link(&mut self, ino: u64, ddir: u64, dname: &[u8], now: Ts) -> Result<Attr, FsError> {
        self.ready()?;
        check_name(dname)?;
        let dedup = self.miss.pending_dedup;
        let level15 = self.level15_allowed;
        let log_blocks = self.dedup_log_blocks();
        let a = self.run(|c| {
            let a = Self::do_link(c, ino, ddir, dname, now)?;
            c.record_dedup(level15, log_blocks, dedup, ddir, a.ino, 0, 0)?;
            Ok(a)
        })?;
        self.miss.pending_dedup = None;
        Ok(a)
    }

    /// Concurrent [`Fs::link`] running on `&self` with caller-local `op`.
    pub fn link_concurrent(
        &self,
        op: &mut super::OpCtx,
        ino: u64,
        ddir: u64,
        dname: &[u8],
        now: Ts,
    ) -> Result<Attr, FsError> {
        self.ready()?;
        check_name(dname)?;
        let dedup = op.dedup;
        let level15 = self.level15_allowed;
        let log_blocks = self.dedup_log_blocks();
        self.run_concurrent(op, false, false, |c| {
            let a = Self::do_link(c, ino, ddir, dname, now)?;
            c.record_dedup(level15, log_blocks, dedup, ddir, a.ino, 0, 0)?;
            Ok(a)
        })
    }

    fn do_symlink(
        c: &mut Ctx<'_, L>,
        dir: u64,
        name: &[u8],
        target: &[u8],
        o: NewLink,
        now: Ts,
    ) -> Result<Attr, FsError> {
        let fileset = c.dir_inode(dir)?.fileset;
        if c.dir_lookup(dir, name)?.is_some() {
            return Err(FsError::Exist);
        }
        let ino = c.alloc_ino(o.for_slot)?;
        let generation = super::ops::init_record(c, ino)?;
        let inline = target.len() <= inode::inline_capacity(c.geo.inode_size, 0);
        let d = DiskInode {
            fileset,
            mode: mode::S_IFLNK | 0o777,
            nlink: 1,
            uid: o.uid,
            gid: o.gid,
            size: target.len() as u64,
            atime: now,
            mtime: now,
            ctime: now,
            btime: now,
            generation,
            repl_data: c.geo.repl_data,
            repl_meta: 1,
            parent_hint: dir,
            flags: if inline { iflags::INLINE_DATA } else { 0 },
            ..DiskInode::default()
        };
        c.put_inode(ino, &d)?;
        if inline {
            let rec = c.rec_mut(ino)?;
            let tail = inode::tail_mut(rec)?;
            tail.fill(0);
            tail.get_mut(..target.len())
                .ok_or(FsError::Corrupt)?
                .copy_from_slice(target);
            inode::reseal_record(rec)?;
        } else {
            let m = c.bmap(ino, 0, Create::Meta)?.ok_or(FsError::Corrupt)?;
            let mut buf = Vec::new();
            buf.try_reserve_exact(symlink_io_len(target.len()))
                .map_err(|_| FsError::NoSpace)?;
            buf.extend_from_slice(target);
            buf.resize(symlink_io_len(target.len()), 0);
            let (loc, alt) = c.locs(&m.ptr)?;
            c.tx.data.push((loc, alt, buf));
        }
        c.touch_dir(dir, 0, now)?;
        let d = c.inode(ino)?;
        c.dir_insert(dir, name, ino, generation, ftype::LNK)?;
        Ok(attr(ino, &d, c.geo))
    }

    /// Create the symbolic link `name` in `dir` pointing to `target`.
    /// Short targets live in the inode tail; longer ones in a data block
    /// written before the transaction commits (§11.2).
    pub fn symlink(
        &mut self,
        dir: u64,
        name: &[u8],
        target: &[u8],
        o: NewLink,
        now: Ts,
    ) -> Result<Attr, FsError> {
        self.ready()?;
        check_name(name)?;
        if target.is_empty() || target.contains(&0) {
            return Err(FsError::Inval);
        }
        if target.len() > MAX_SYMLINK {
            return Err(FsError::NameTooLong);
        }
        self.ino_slot = o.for_slot;
        let dedup = self.miss.pending_dedup;
        let level15 = self.level15_allowed;
        let log_blocks = self.dedup_log_blocks();
        let a = self.run(|c| {
            let a = Self::do_symlink(c, dir, name, target, o, now)?;
            c.record_dedup(level15, log_blocks, dedup, dir, a.ino, 0, 0)?;
            Ok(a)
        })?;
        self.miss.pending_dedup = None;
        Ok(a)
    }

    /// Concurrent [`Fs::symlink`] running on `&self` with caller-local `op`.
    #[allow(clippy::too_many_arguments)]
    pub fn symlink_concurrent(
        &self,
        op: &mut super::OpCtx,
        dir: u64,
        name: &[u8],
        target: &[u8],
        o: NewLink,
        now: Ts,
    ) -> Result<Attr, FsError> {
        self.ready()?;
        check_name(name)?;
        if target.is_empty() || target.contains(&0) {
            return Err(FsError::Inval);
        }
        if target.len() > MAX_SYMLINK {
            return Err(FsError::NameTooLong);
        }
        let dedup = op.dedup;
        let level15 = self.level15_allowed;
        let log_blocks = self.dedup_log_blocks();
        self.run_concurrent(op, false, false, |c| {
            let a = Self::do_symlink(c, dir, name, target, o, now)?;
            c.record_dedup(level15, log_blocks, dedup, dir, a.ino, 0, 0)?;
            Ok(a)
        })
    }

    fn do_readlink(c: &mut Ctx<'_, L>, ino: u64) -> Result<Vec<u8>, FsError> {
        let d = c.inode(ino)?;
        if d.mode & mode::S_IFMT != mode::S_IFLNK {
            return Err(FsError::Inval);
        }
        let n = usize::try_from(d.size).map_err(|_| FsError::Corrupt)?;
        if n > MAX_SYMLINK {
            return Err(FsError::Corrupt);
        }
        let mut out = Vec::new();
        out.try_reserve_exact(n).map_err(|_| FsError::NoSpace)?;
        if d.flags & iflags::INLINE_DATA != 0 {
            out.extend_from_slice(inode::inline_data(c.rec(ino)?, &d)?);
            return Ok(out);
        }
        let m = c.bmap(ino, 0, Create::No)?.ok_or(FsError::Corrupt)?;
        let loc: Loc = c.sub_unit(&m.ptr, 0)?;
        c.lock(c.rec_key(ino), tess_proto::types::Mode::Ro, loc)?;
        let b = c.read(loc, symlink_io_len(n))?;
        out.extend_from_slice(b.get(..n).ok_or(FsError::Corrupt)?);
        Ok(out)
    }

    /// Target of the symbolic link `ino`.
    pub fn readlink(&mut self, ino: u64) -> Result<Vec<u8>, FsError> {
        self.ready()?;
        self.run(|c| Self::do_readlink(c, ino))
    }

    /// Concurrent [`Fs::readlink`] running on `&self` with caller-local `op`.
    pub fn readlink_concurrent(&self, op: &mut super::OpCtx, ino: u64) -> Result<Vec<u8>, FsError> {
        self.ready()?;
        self.run_concurrent(op, false, false, |c| Self::do_readlink(c, ino))
    }
}

fn symlink_io_len(n: usize) -> usize {
    n.div_ceil(SYMLINK_IO_ALIGN).max(1) * SYMLINK_IO_ALIGN
}

/// Owner of a whiteout: the source directory's (the VFS checked that the
/// caller may write there; overlayfs does not look at it).
fn whiteout_owner(d: &tess_format::inode::DiskInode) -> (u32, u32) {
    (d.uid, d.gid)
}

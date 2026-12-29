//! Filesets (§16.2): named directory subtrees with their own id, junctions
//! (`create`, `link`, `unlink`, `delete`) and per-space inode limits. Every
//! inode records its fileset (`DiskInode.fileset`, inherited from the
//! directory it is created in); usage and limits per fileset are a third
//! quota kind ([`super::quota::kind::FILESET`]), while independent filesets
//! also track per-space inode allocation and optional `max_inodes` caps in
//! higher blocks of `sysino::FSETTAB` ([`super::quota::kind::SPACE`]).
//!
//! Moving a name across filesets fails with `EXDEV`, as does a hard link.
//! The root of a fileset is a directory flagged `FSET_ROOT`; the root
//! directory is fileset 0.
//!
//! Block 0 of the fileset table (inode 7) holds [`FilesetEntry`] records
//! under the `FsGlobal(TOK_FSETTAB)` token.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use tess_format::block::BlockType;
use tess_format::dir::ftype;
use tess_format::inode::{self, DiskInode, Ts, iflags, mode};
use tess_format::inomap::INOS_PER_REGION;
use tess_format::systab::{
    FilesetEntry, decode_table, encode_table, fset_flags, records_per_block,
};
use tess_proto::types::{Mode, TokenKey};

use super::bmap::Create;
use super::dir::check_name;
use super::geo::sysino;
use super::ops::{Attr, Fs, attr, barrier_key};
use super::{Ctx, FsError};

/// Longest fileset name.
pub const MAX_FSET_NAME: usize = 64;

/// Maximum blocks freed in one resumable step of `fileset_delete_step`.
const FSET_DEL_BLOCKS: u64 = 512;
/// Maximum inodes freed in one resumable purge/tree step of `fileset_delete_step`.
/// Kept small so `InodeRec`/`InodeObj`/`InoRegion`/`Alloc`/`Quota`/`Shadow`
/// tokens stay well below kernel `TESS_TOKSET_MAX` (64).
const FSET_DEL_PURGE_INODES: usize = 4;
/// Maximum inodes inspected in one read-only scan step of `fileset_delete_step`
/// (`<= 32` `InodeRec` tokens + `<= 8` `InoRegion` tokens < `TESS_TOKSET_MAX`).
const FSET_DEL_SCAN_INODES: usize = 32;
/// Maximum inode allocation map regions scanned in one step of `fileset_delete_step`.
const FSET_DEL_SCAN_REGIONS: u32 = 8;
/// Persist `del_cursor` to `FSETTAB` at least every this many inodes scanned
/// during a fallback inode-map scan, bounding crash-recovery rescan work.
const FSET_DEL_CKPT_STRIDE: u64 = 16 * (INOS_PER_REGION as u64);
/// Maximum directory depth tracked during bottom-up tree deletion.
const FSET_DEL_MAX_DEPTH: usize = 4096;
/// Maximum inode allocation map regions scanned in one step of `activate_fileset_links_step`.
const FSET_SCAN_REGIONS: u32 = 16;
/// Maximum user inodes inspected in one step of `activate_fileset_links_step`.
const FSET_SCAN_INODES: usize = 256;

/// Progress of [`Fs::activate_fileset_links_step`] across bounded steps and
/// `Need` / `NeedTok` retries.
#[derive(Debug, Default)]
pub(super) struct LinkScan {
    next_reg: u32,
    step_end_reg: Option<u32>,
    step_inos_left: usize,
    pending_inos: VecDeque<u64>,
    counts: BTreeMap<u32, u64>,
    spaces: Vec<(u32, u32)>,
    scan_done: bool,
    charged: Option<Vec<FilesetEntry>>,
}

/// Transient progress of [`Fs::fileset_delete_step`] across bounded steps and
/// `Need` / `NeedTok` retries (§16.2).
#[derive(Debug, Default)]
pub(super) struct DelScan {
    fset_id: u32,
    linked: bool,
    root_change: u64,
    dir_stack: Vec<u64>,
    tree_done: bool,
    orphan_cursor: u64,
    orphan_done: bool,
    need_full_scan: Option<bool>,
    full_cursor: u64,
    last_ckpt: u64,
    need_ckpt: bool,
    pending: VecDeque<u64>,
    ready_finish: bool,
}

/// Creation options for [`Fs::fileset_create_unlinked`], [`Fs::fileset_create_at`]
/// and [`Fs::fileset_create_with`].
#[derive(Debug, Clone, Copy, Default)]
pub struct FilesetCreateOpts<'a> {
    /// Make an independent fileset (the root of its own inode space, §16.2).
    pub independent: bool,
    /// Explicit inode space name for a dependent fileset (`None` / empty:
    /// space 0 when unlinked, or the parent directory's space when linked).
    pub space_name: Option<&'a [u8]>,
    /// Hard inode limit of an independent fileset's space (`0` = unlimited).
    pub max_inodes: u64,
}

/// A fileset as reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fileset {
    pub id: u32,
    pub name: Vec<u8>,
    /// An independent fileset: the root of an inode space (§16.2).
    pub independent: bool,
    /// Detached from the live namespace (`mmcrfileset`, `mmunlinkfileset`).
    pub unlinked: bool,
    /// Being deleted in resumable steps (`tess fileset delete`).
    pub deleting: bool,
    pub root_ino: u64,
    pub parent: u32,
    /// Snapshot/inode space (`0` for root space, else an independent fileset id).
    pub inode_space: u32,
    /// Hard inode cap of this independent space (`0` = unlimited).
    pub max_inodes: u64,
    /// Total allocated inodes in this independent space (when tracked).
    pub space_used_inodes: u64,
    pub junction_dir: u64,
    /// Relative path from mount root (`""` for fileset 0 or while unlinked).
    pub junction_path: Vec<u8>,
    pub created_ns: u64,
}

pub(crate) fn name_of(e: &FilesetEntry) -> Vec<u8> {
    e.name.iter().copied().take_while(|b| *b != 0).collect()
}

fn check_fset_name(name: &[u8]) -> Result<(), FsError> {
    if name.is_empty()
        || name.len() > MAX_FSET_NAME
        || name.contains(&0)
        || name.contains(&b'/')
        || name == b"."
        || name == b".."
    {
        return Err(FsError::Inval);
    }
    Ok(())
}

fn ts_ns(now: Ts) -> u64 {
    (now.sec.max(0) as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(now.nsec))
}

fn next_fileset_id(v: &[FilesetEntry], snaps: &[super::geo::Snap]) -> u32 {
    let max_f = v.iter().map(|e| e.id).max().unwrap_or(0);
    let max_s = snaps.iter().map(|s| s.space).max().unwrap_or(0);
    max_f.max(max_s).saturating_add(1)
}

fn resolve_space_opt(
    v: &[FilesetEntry],
    independent: bool,
    id: u32,
    default_space: u32,
    space_name: Option<&[u8]>,
) -> Result<u32, FsError> {
    if independent {
        if space_name.is_some_and(|s| !s.is_empty()) {
            return Err(FsError::Inval);
        }
        return Ok(id);
    }
    let Some(sn) = space_name.filter(|s| !s.is_empty()) else {
        return Ok(default_space);
    };
    if sn == b"root" {
        return Ok(0);
    }
    let se = v
        .iter()
        .find(|e| {
            e.id != 0
                && name_of(e) == sn
                && e.flags & fset_flags::INDEPENDENT != 0
                && e.flags & fset_flags::DELETING == 0
        })
        .ok_or(FsError::NoEnt)?;
    Ok(se.id)
}

impl<L: crate::sync::LockBackend> Ctx<'_, L> {
    fn fsettab(
        &mut self,
    ) -> Result<(tess_format::addr::BlockPtr, tess_format::block::Expect), FsError> {
        let a = self
            .bmap(sysino::FSETTAB, 0, Create::No)?
            .ok_or(FsError::Inval)?
            .ptr;
        let g = self.inode(sysino::FSETTAB)?.generation;
        Ok((a, self.expect(BlockType::FsetTab, sysino::FSETTAB, g, 0)))
    }

    /// Every fileset (the table).
    pub(crate) fn filesets(&mut self) -> Result<Vec<FilesetEntry>, FsError> {
        let (a, exp) = self.fsettab()?;
        let mut v = Vec::new();
        decode_table::<FilesetEntry>(self.block(&a, &exp)?, &mut |_, e| {
            v.push(e);
            Ok(())
        })?;
        Ok(v)
    }

    /// Name of fileset `id` (`"root"` for 0).
    pub(crate) fn fileset_name(&mut self, id: u32) -> Result<Vec<u8>, FsError> {
        if id == 0 {
            return Ok(b"root".to_vec());
        }
        let v = self.filesets()?;
        Ok(v.iter()
            .find(|e| e.id == id)
            .map_or_else(|| b"root".to_vec(), name_of))
    }

    fn put_filesets(&mut self, v: &[FilesetEntry]) -> Result<(), FsError> {
        let (a, exp) = self.fsettab()?;
        self.need(
            TokenKey::FsGlobal {
                what: crate::tok::TOK_FSETTAB,
            },
            Mode::Xw,
        )?;
        self.block_mut(&a, &exp, |pl| {
            if v.len() > records_per_block::<FilesetEntry>(pl.len()) {
                return Err(FsError::NoSpace);
            }
            encode_table(pl, v.iter())?;
            Ok(())
        })
    }

    /// Find the directory entry name in `dir` pointing to `target_ino`.
    pub(crate) fn dir_entry_name(
        &mut self,
        dir: u64,
        target_ino: u64,
    ) -> Result<Option<Vec<u8>>, FsError> {
        let mut pos = 0;
        loop {
            let (v, end) = self.dir_read(dir, pos, 64)?;
            if let Some(e) = v.iter().find(|e| e.ino == target_ino) {
                return Ok(Some(e.name.clone()));
            }
            match v.last() {
                Some(e) if !end => pos = e.next,
                _ => return Ok(None),
            }
        }
    }

    /// Relative path from `sysino::ROOT` to a linked fileset's root directory.
    #[inline(never)]
    fn junction_rel_path(&mut self, e: &FilesetEntry) -> Result<Vec<u8>, FsError> {
        if e.id == 0 || e.flags & fset_flags::UNLINKED != 0 {
            return Ok(Vec::new());
        }
        let mut segs: Vec<Vec<u8>> = Vec::new();
        let mut cur = e.root_ino;
        for _ in 0..256 {
            if cur == sysino::ROOT {
                break;
            }
            let pdir = if cur == e.root_ino && e.junction_dir != 0 {
                e.junction_dir
            } else {
                self.dir_inode(cur)?.parent_hint
            };
            if pdir == cur || pdir == 0 {
                return Ok(Vec::new());
            }
            let Some(seg) = self.dir_entry_name(pdir, cur)? else {
                return Ok(Vec::new());
            };
            segs.push(seg);
            cur = pdir;
        }
        let mut out = Vec::new();
        for (i, seg) in segs.iter().rev().enumerate() {
            if i > 0 {
                out.push(b'/');
            }
            out.extend_from_slice(seg);
        }
        Ok(out)
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// Ensure `INCOMPAT_FILESET_LINKS` is active on the descriptor, seeding
    /// space inode ledgers first if the file system already has pre-level-11
    /// independent filesets (§16.2, §18.4).
    #[inline(never)]
    pub fn activate_fileset_links(&mut self) -> Result<(), FsError> {
        while !self.activate_fileset_links_step()? {}
        Ok(())
    }

    /// Whether a fileset operation with `opts` (or `always` for unlinked /
    /// junction / `max_inodes` commands) needs `INCOMPAT_FILESET_LINKS`.
    pub fn fileset_needs_links(&self, always: bool, opts: FilesetCreateOpts<'_>) -> bool {
        (self.link_scan.is_some() || !self.has_fileset_links())
            && (always
                || opts.max_inodes != 0
                || opts.space_name.is_some_and(|s| !s.is_empty())
                || (self.fileset_links_allowed && opts.independent))
    }

    /// One bounded, cache-safe step of activating `INCOMPAT_FILESET_LINKS`
    /// (§16.2, §18.4): returns `true` once active on the descriptor.
    #[inline(never)]
    pub fn activate_fileset_links_step(&mut self) -> Result<bool, FsError> {
        self.ready()?;
        if !self.fileset_links_allowed {
            return Err(FsError::Inval);
        }
        if self.has_fileset_links() && self.link_scan.is_none() {
            return Ok(true);
        }
        if self.link_scan.is_none() {
            let (has_legacy_indep, spaces) = self.run(|c| {
                c.need(barrier_key(), Mode::Xw)?;
                let v = c.filesets()?;
                let legacy = v.iter().any(|e| {
                    e.id != 0
                        && e.flags & fset_flags::INDEPENDENT != 0
                        && e.flags & fset_flags::EXPLICIT_SPACE == 0
                });
                let sp = if legacy {
                    super::snap::fileset_spaces(&v)
                } else {
                    Vec::new()
                };
                Ok((legacy, sp))
            })?;
            if !has_legacy_indep {
                self.need_fileset_links()?;
                return Ok(true);
            }
            self.link_scan = Some(Box::new(LinkScan {
                spaces,
                ..LinkScan::default()
            }));
        }
        self.run(|c| c.need(barrier_key(), Mode::Xw))?;
        let Some(mut scan) = self.link_scan.take() else {
            return Ok(false);
        };
        let step = if scan.scan_done {
            self.finish_fileset_links(&mut scan).map(|()| true)
        } else {
            match self.link_scan_step(&mut scan) {
                Ok(true) => {
                    scan.scan_done = true;
                    self.finish_fileset_links(&mut scan).map(|()| true)
                }
                other => other,
            }
        };
        match step {
            Ok(false) => {
                self.link_scan = Some(scan);
                Ok(false)
            }
            Err(e) => {
                if matches!(
                    e,
                    FsError::Need
                        | FsError::NeedTok
                        | FsError::NeedDisk
                        | FsError::NeedCommit
                        | FsError::NeedDrain
                        | FsError::NeedAlloc
                ) {
                    self.link_scan = Some(scan);
                }
                Err(e)
            }
            Ok(true) => Ok(true),
        }
    }

    #[inline(never)]
    fn link_scan_step(&mut self, scan: &mut LinkScan) -> Result<bool, FsError> {
        let (n_reg, block_shift) = {
            let geo = self.geometry().ok_or(FsError::Stale)?;
            (geo.n_ino_regions, geo.block_shift)
        };
        if !scan.pending_inos.is_empty() {
            let mut left = if scan.step_inos_left == 0 {
                FSET_SCAN_INODES
            } else {
                scan.step_inos_left
            };
            let mut need = false;
            let mut deferred = VecDeque::new();
            while left > 0 {
                let Some(ino) = scan.pending_inos.pop_front() else {
                    break;
                };
                if need && self.reads_backlog_full() {
                    scan.pending_inos.push_front(ino);
                    break;
                }
                match self.run(|c| c.raw_inode(ino)) {
                    Ok(Some(d)) => {
                        left -= 1;
                        let sp = scan
                            .spaces
                            .binary_search_by_key(&d.fileset, |(x, _)| *x)
                            .ok()
                            .and_then(|i| scan.spaces.get(i))
                            .map_or(0, |(_, s)| *s);
                        if sp != 0 {
                            *scan.counts.entry(sp).or_insert(0) += 1;
                        }
                    }
                    Ok(None) => {
                        left -= 1;
                    }
                    Err(FsError::Need) => {
                        need = true;
                        deferred.push_back(ino);
                    }
                    Err(e) => {
                        scan.pending_inos.push_front(ino);
                        while let Some(prev) = deferred.pop_back() {
                            scan.pending_inos.push_front(prev);
                        }
                        scan.step_inos_left = left;
                        return Err(e);
                    }
                }
            }
            while let Some(prev) = deferred.pop_back() {
                scan.pending_inos.push_front(prev);
            }
            if need {
                scan.step_inos_left = left;
                return Err(FsError::Need);
            }
            scan.step_inos_left = 0;
            if !scan.pending_inos.is_empty() {
                return Ok(false);
            }
        }
        if scan.next_reg < n_reg {
            let max_r =
                ((self.cache_cap() / 2) >> block_shift).clamp(1, FSET_SCAN_REGIONS as usize) as u32;
            let end_r = *scan
                .step_end_reg
                .get_or_insert_with(|| scan.next_reg.saturating_add(max_r).min(n_reg));
            let end_r = end_r.min(n_reg);
            let mut need = false;
            let mut r = scan.next_reg;
            while r < end_r {
                if need && self.reads_backlog_full() {
                    break;
                }
                match self.run(|c| c.ino_states(r)) {
                    Ok(states) => {
                        if !need {
                            for (ino, st) in states {
                                if ino >= sysino::FIRST_USER
                                    && st != tess_format::inomap::InoState::Reserved
                                {
                                    scan.pending_inos.push_back(ino);
                                }
                            }
                            scan.next_reg = r + 1;
                        }
                    }
                    Err(FsError::Need) => {
                        need = true;
                    }
                    Err(e) => return Err(e),
                }
                r += 1;
            }
            if need {
                return Err(FsError::Need);
            }
            scan.step_end_reg = None;
            if scan.next_reg < n_reg || !scan.pending_inos.is_empty() {
                return Ok(false);
            }
        }
        Ok(true)
    }

    #[inline(never)]
    fn finish_fileset_links(&mut self, scan: &mut LinkScan) -> Result<(), FsError> {
        self.need_fileset_links()?;
        if scan.charged.is_none() {
            let counts = &scan.counts;
            let v = self.run(|c| {
                c.need(barrier_key(), Mode::Xw)?;
                let mut v = c.filesets()?;
                let spaces = super::snap::fileset_spaces(&v);
                let sp_of = |fid: u32| {
                    spaces
                        .binary_search_by_key(&fid, |(x, _)| *x)
                        .ok()
                        .and_then(|i| spaces.get(i))
                        .map_or(0, |(_, s)| *s)
                };
                for e in &mut v {
                    if e.id != 0 && e.flags & fset_flags::EXPLICIT_SPACE == 0 {
                        e.flags |= fset_flags::EXPLICIT_SPACE;
                        e.inode_space = sp_of(e.id);
                    }
                }
                for (&sp, &cnt) in counts {
                    if cnt > 0
                        && let Ok(delta) = i64::try_from(cnt)
                    {
                        c.charge_space(sp, delta, false)?;
                    }
                }
                c.put_filesets(&v)?;
                Ok(v)
            })?;
            scan.charged = Some(v);
        }
        self.sync()?;
        if let Some(v) = &scan.charged {
            self.set_fileset_spaces(v);
        }
        Ok(())
    }

    /// Create fileset `name` rooted at the empty directory `root` (§16.2):
    /// files created below it belong to it.
    pub fn fileset_create(&mut self, name: &[u8], root: u64, now: Ts) -> Result<u32, FsError> {
        self.fileset_create_in(name, root, false, now)
    }

    /// [`Fs::fileset_create`], `independent` (feature level 7, §18.4).
    pub fn fileset_create_in(
        &mut self,
        name: &[u8],
        root: u64,
        independent: bool,
        now: Ts,
    ) -> Result<u32, FsError> {
        self.fileset_create_with(
            name,
            root,
            FilesetCreateOpts {
                independent,
                ..FilesetCreateOpts::default()
            },
            now,
        )
    }

    /// Adopt empty existing directory `root` as the root of new fileset `name`
    /// with extended [`FilesetCreateOpts`] (§16.2).
    #[inline(never)]
    pub fn fileset_create_with(
        &mut self,
        name: &[u8],
        root: u64,
        opts: FilesetCreateOpts<'_>,
        now: Ts,
    ) -> Result<u32, FsError> {
        self.ready()?;
        check_fset_name(name)?;
        if !opts.independent && opts.max_inodes != 0 {
            return Err(FsError::Inval);
        }
        if opts.independent {
            self.run(|c| c.need(barrier_key(), Mode::Xw))?;
            self.need_snap_spaces()?;
        }
        let want_links = opts.max_inodes != 0
            || opts.space_name.is_some_and(|s| !s.is_empty())
            || (self.fileset_links_allowed && opts.independent);
        if want_links {
            self.activate_fileset_links()?;
        }
        let use_explicit = self.has_fileset_links();
        let (id, v) = self.run(|c| {
            let mut v = c.filesets()?;
            if v.iter().any(|e| name_of(e) == name) {
                return Err(FsError::Exist);
            }
            let id = next_fileset_id(&v, &c.geo.snaps);
            let mut d = c.dir_inode(root)?;
            if root == sysino::ROOT || d.flags & iflags::FSET_ROOT != 0 {
                return Err(FsError::Busy);
            }
            if !c.dir_is_empty(root)? {
                return Err(FsError::NotEmpty);
            }
            let parent = d.fileset;
            let parent_space = c.geo.space_of_fileset(parent);
            let space = resolve_space_opt(&v, opts.independent, id, parent_space, opts.space_name)?;
            if !opts.independent && space != parent_space {
                return Err(FsError::Xdev);
            }
            if opts.independent || space != 0 || use_explicit {
                c.need(barrier_key(), Mode::Xw)?;
            }
            if opts.independent && opts.max_inodes != 0 {
                c.set_space_max_inodes(id, opts.max_inodes)?;
            }
            d.fileset = id;
            d.flags |= iflags::FSET_ROOT;
            d.ctime = super::mono_ctime(d.ctime, now);
            c.put_inode(root, &d)?;
            if use_explicit && space != 0 {
                c.charge_space(space, 1, true)?;
            }
            let mut flags = if opts.independent {
                fset_flags::INDEPENDENT
            } else {
                0
            };
            if use_explicit {
                flags |= fset_flags::EXPLICIT_SPACE;
            }
            v.push(FilesetEntry {
                id,
                flags,
                root_ino: root,
                parent,
                inode_space: if use_explicit { space } else { 0 },
                created_ns: ts_ns(now),
                name: super::mkfs::fset_name(name),
                max_inodes: opts.max_inodes,
                junction_dir: if use_explicit { d.parent_hint } else { 0 },
                del_cursor: 0,
            });
            c.put_filesets(&v)?;
            Ok((id, v))
        })?;
        self.set_fileset_spaces(&v);
        Ok(id)
    }

    /// Create an *unlinked* fileset `name` (`mmcrfileset` without `-J`, §16.2):
    /// allocates a dedicated `FSET_ROOT` directory inode whose `parent_hint`
    /// names itself, detached from the live namespace until [`Fs::fileset_link`].
    #[inline(never)]
    pub fn fileset_create_unlinked(
        &mut self,
        name: &[u8],
        opts: FilesetCreateOpts<'_>,
        now: Ts,
    ) -> Result<u32, FsError> {
        self.ready()?;
        check_fset_name(name)?;
        if !opts.independent && opts.max_inodes != 0 {
            return Err(FsError::Inval);
        }
        if opts.independent {
            self.run(|c| c.need(barrier_key(), Mode::Xw))?;
            self.need_snap_spaces()?;
        }
        self.activate_fileset_links()?;
        let (id, v) = self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let mut v = c.filesets()?;
            if v.iter().any(|e| name_of(e) == name) {
                return Err(FsError::Exist);
            }
            let id = next_fileset_id(&v, &c.geo.snaps);
            let space = resolve_space_opt(&v, opts.independent, id, 0, opts.space_name)?;
            if opts.independent && opts.max_inodes != 0 {
                c.set_space_max_inodes(id, opts.max_inodes)?;
            }
            let (root_ino, generation) = super::ops::alloc_and_init_inode(c, None)?;
            let d = DiskInode {
                fileset: id,
                mode: mode::S_IFDIR | 0o755,
                nlink: 2,
                uid: 0,
                gid: 0,
                atime: now,
                mtime: now,
                ctime: now,
                btime: now,
                generation,
                repl_data: c.geo.repl_data,
                repl_meta: 1,
                parent_hint: root_ino,
                pool: c.geo.default_pool(),
                flags: iflags::DIR_HASHED | iflags::FSET_ROOT,
                ..DiskInode::default()
            };
            c.put_inode(root_ino, &d)?;
            c.dir_init(root_ino)?;
            if space != 0 {
                c.charge_space(space, 1, true)?;
            }
            let mut flags = fset_flags::UNLINKED | fset_flags::EXPLICIT_SPACE;
            if opts.independent {
                flags |= fset_flags::INDEPENDENT;
            }
            v.push(FilesetEntry {
                id,
                flags,
                root_ino,
                parent: 0,
                inode_space: space,
                created_ns: ts_ns(now),
                name: super::mkfs::fset_name(name),
                max_inodes: opts.max_inodes,
                junction_dir: 0,
                del_cursor: 0,
            });
            c.put_filesets(&v)?;
            Ok((id, v))
        })?;
        self.sync()?;
        self.set_fileset_spaces(&v);
        Ok(id)
    }

    /// Create fileset `name` and link it at new entry `leaf_name` in
    /// `parent_dir` (`mmcrfileset` + `mmlinkfileset -J`, §16.2).
    #[inline(never)]
    pub fn fileset_create_at(
        &mut self,
        name: &[u8],
        parent_dir: u64,
        leaf_name: &[u8],
        opts: FilesetCreateOpts<'_>,
        now: Ts,
    ) -> Result<(u32, Attr), FsError> {
        self.ready()?;
        check_fset_name(name)?;
        check_name(leaf_name)?;
        if !opts.independent && opts.max_inodes != 0 {
            return Err(FsError::Inval);
        }
        if opts.independent {
            self.run(|c| c.need(barrier_key(), Mode::Xw))?;
            self.need_snap_spaces()?;
        }
        self.activate_fileset_links()?;
        let (id, a, v) = self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let mut v = c.filesets()?;
            if v.iter().any(|e| name_of(e) == name) {
                return Err(FsError::Exist);
            }
            let pd = c.dir_inode(parent_dir)?;
            if c.geo.is_fileset_unlinked(pd.fileset) {
                return Err(FsError::Stale);
            }
            if c.dir_lookup(parent_dir, leaf_name)?.is_some() {
                return Err(FsError::Exist);
            }
            let id = next_fileset_id(&v, &c.geo.snaps);
            let parent_space = c.geo.space_of_fileset(pd.fileset);
            let space = resolve_space_opt(&v, opts.independent, id, parent_space, opts.space_name)?;
            if !opts.independent && space != parent_space {
                return Err(FsError::Xdev);
            }
            if opts.independent && opts.max_inodes != 0 {
                c.set_space_max_inodes(id, opts.max_inodes)?;
            }
            c.rec_for_change(parent_dir)?;
            let (root_ino, generation) = super::ops::alloc_and_init_inode(c, None)?;
            let d = DiskInode {
                fileset: id,
                mode: mode::S_IFDIR | 0o755,
                nlink: 2,
                uid: 0,
                gid: 0,
                atime: now,
                mtime: now,
                ctime: now,
                btime: now,
                generation,
                repl_data: c.geo.repl_data,
                repl_meta: 1,
                parent_hint: parent_dir,
                pool: c.geo.default_pool(),
                flags: iflags::DIR_HASHED | iflags::FSET_ROOT,
                ..DiskInode::default()
            };
            c.put_inode(root_ino, &d)?;
            c.dir_init(root_ino)?;
            if space != 0 {
                c.charge_space(space, 1, true)?;
            }
            c.dir_insert(parent_dir, leaf_name, root_ino, generation, ftype::DIR)?;
            c.touch_dir(parent_dir, 1, now)?;
            let mut flags = fset_flags::EXPLICIT_SPACE;
            if opts.independent {
                flags |= fset_flags::INDEPENDENT;
            }
            v.push(FilesetEntry {
                id,
                flags,
                root_ino,
                parent: pd.fileset,
                inode_space: space,
                created_ns: ts_ns(now),
                name: super::mkfs::fset_name(name),
                max_inodes: opts.max_inodes,
                junction_dir: parent_dir,
                del_cursor: 0,
            });
            c.put_filesets(&v)?;
            let rd = c.inode(root_ino)?;
            Ok((id, attr(root_ino, &rd, c.geo), v))
        })?;
        self.sync()?;
        self.set_fileset_spaces(&v);
        Ok((id, a))
    }

    /// Link unlinked fileset `name` at new entry `leaf_name` in `parent_dir`
    /// (`mmlinkfileset -J`, §16.2).
    #[inline(never)]
    pub fn fileset_link(
        &mut self,
        name: &[u8],
        parent_dir: u64,
        leaf_name: &[u8],
        now: Ts,
    ) -> Result<Attr, FsError> {
        self.ready()?;
        check_fset_name(name)?;
        check_name(leaf_name)?;
        self.activate_fileset_links()?;
        let (a, v) = self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let mut v = c.filesets()?;
            let i = v
                .iter()
                .position(|e| e.id != 0 && name_of(e) == name)
                .ok_or(FsError::NoEnt)?;
            let e = *v.get(i).ok_or(FsError::Corrupt)?;
            if e.flags & fset_flags::DELETING != 0 || e.flags & fset_flags::UNLINKED == 0 {
                return Err(FsError::Busy);
            }
            let pd = c.dir_inode(parent_dir)?;
            if c.geo.is_fileset_unlinked(pd.fileset) {
                return Err(FsError::Stale);
            }
            if c.dir_lookup(parent_dir, leaf_name)?.is_some() {
                return Err(FsError::Exist);
            }
            let parent_space = c.geo.space_of_fileset(pd.fileset);
            let want_space = if e.flags & fset_flags::INDEPENDENT != 0 {
                e.id
            } else if e.flags & fset_flags::EXPLICIT_SPACE != 0 {
                e.inode_space
            } else {
                0
            };
            if e.flags & fset_flags::INDEPENDENT == 0 && parent_space != want_space {
                return Err(FsError::Xdev);
            }
            c.rec_for_change(parent_dir)?;
            c.rec_for_change(e.root_ino)?;
            let rd = c.dir_inode(e.root_ino)?;
            c.dir_insert(parent_dir, leaf_name, e.root_ino, rd.generation, ftype::DIR)?;
            c.touch_dir(parent_dir, 1, now)?;
            let mut rd = c.dir_inode(e.root_ino)?;
            rd.parent_hint = parent_dir;
            rd.ctime = super::mono_ctime(rd.ctime, now);
            rd.change_count += 1;
            c.put_inode(e.root_ino, &rd)?;
            let slot = v.get_mut(i).ok_or(FsError::Corrupt)?;
            slot.flags = (slot.flags & !fset_flags::UNLINKED) | fset_flags::EXPLICIT_SPACE;
            slot.inode_space = want_space;
            slot.parent = pd.fileset;
            slot.junction_dir = parent_dir;
            c.put_filesets(&v)?;
            Ok((attr(e.root_ino, &rd, c.geo), v))
        })?;
        self.sync()?;
        self.set_fileset_spaces(&v);
        Ok(a)
    }

    /// Look up the `(id, junction_parent_dir, root_ino)` of a linked fileset
    /// before unlinking it (for VFS/cluster busy checking).
    pub fn fileset_unlink_target(&mut self, name: &[u8]) -> Result<(u32, u64, u64), FsError> {
        self.ready()?;
        check_fset_name(name)?;
        if !self.fileset_links_allowed {
            return Err(FsError::Inval);
        }
        self.run(|c| {
            let v = c.filesets()?;
            let e = v
                .iter()
                .find(|e| e.id != 0 && name_of(e) == name)
                .copied()
                .ok_or(FsError::NoEnt)?;
            if e.flags & (fset_flags::UNLINKED | fset_flags::DELETING) != 0 {
                return Err(FsError::Inval);
            }
            if v.iter().any(|ch| {
                ch.id != 0
                    && ch.id != e.id
                    && ch.flags & fset_flags::UNLINKED == 0
                    && ch.parent == e.id
            }) {
                return Err(FsError::Busy);
            }
            let rd = c.dir_inode(e.root_ino)?;
            let pdir = if e.junction_dir != 0 {
                e.junction_dir
            } else {
                rd.parent_hint
            };
            Ok((e.id, pdir, e.root_ino))
        })
    }

    /// Unlink fileset `name` from its junction directory while keeping all of
    /// its inodes, data blocks, quotas and snapshots (`mmunlinkfileset`, §16.2).
    /// Returns `(id, old_parent_dir, root_ino)`.
    #[inline(never)]
    pub fn fileset_unlink(&mut self, name: &[u8], now: Ts) -> Result<(u32, u64, u64), FsError> {
        self.ready()?;
        check_fset_name(name)?;
        self.activate_fileset_links()?;
        let (id, pdir, root_ino, v) = self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let mut v = c.filesets()?;
            let i = v
                .iter()
                .position(|e| e.id != 0 && name_of(e) == name)
                .ok_or(FsError::NoEnt)?;
            let e = *v.get(i).ok_or(FsError::Corrupt)?;
            if e.flags & (fset_flags::UNLINKED | fset_flags::DELETING) != 0 {
                return Err(FsError::Inval);
            }
            // Refuse while any child fileset is still linked inside it (§16.2).
            if v.iter().any(|ch| {
                ch.id != 0
                    && ch.id != e.id
                    && ch.flags & fset_flags::UNLINKED == 0
                    && ch.parent == e.id
            }) {
                return Err(FsError::Busy);
            }
            let rd = c.dir_inode(e.root_ino)?;
            let pdir = if e.junction_dir != 0 {
                e.junction_dir
            } else {
                rd.parent_hint
            };
            let jname = c
                .dir_entry_name(pdir, e.root_ino)?
                .ok_or(FsError::Corrupt)?;
            c.rec_for_change(pdir)?;
            c.rec_for_change(e.root_ino)?;
            c.dir_remove(pdir, &jname)?;
            c.touch_dir(pdir, -1, now)?;
            let mut rd = c.dir_inode(e.root_ino)?;
            rd.parent_hint = e.root_ino;
            rd.ctime = super::mono_ctime(rd.ctime, now);
            rd.change_count += 1;
            c.put_inode(e.root_ino, &rd)?;
            let space = c.geo.space_of_fileset(e.id);
            let slot = v.get_mut(i).ok_or(FsError::Corrupt)?;
            slot.flags |= fset_flags::UNLINKED | fset_flags::EXPLICIT_SPACE;
            slot.inode_space = space;
            slot.parent = 0;
            slot.junction_dir = 0;
            c.put_filesets(&v)?;
            Ok((e.id, pdir, e.root_ino, v))
        })?;
        self.sync()?;
        self.set_fileset_spaces(&v);
        Ok((id, pdir, root_ino))
    }

    /// Set or clear (`0`) the hard inode limit of independent fileset `name`
    /// (`mmchfileset --inode-limit`, §16.2).
    #[inline(never)]
    pub fn fileset_set_max_inodes(&mut self, name: &[u8], max_inodes: u64) -> Result<u64, FsError> {
        self.ready()?;
        check_fset_name(name)?;
        self.activate_fileset_links()?;
        // Ensure pending uncommitted space deltas on this node are folded.
        self.sync()?;
        let (used, v) = self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let mut v = c.filesets()?;
            let i = v
                .iter()
                .position(|e| e.id != 0 && name_of(e) == name)
                .ok_or(FsError::NoEnt)?;
            let e = *v.get(i).ok_or(FsError::Corrupt)?;
            if e.flags & fset_flags::DELETING != 0 {
                return Err(FsError::Busy);
            }
            if e.flags & fset_flags::INDEPENDENT == 0 {
                return Err(FsError::Inval);
            }
            let used = c.set_space_max_inodes(e.id, max_inodes)?;
            let slot = v.get_mut(i).ok_or(FsError::Corrupt)?;
            slot.max_inodes = max_inodes;
            slot.flags |= fset_flags::EXPLICIT_SPACE;
            slot.inode_space = e.id;
            c.put_filesets(&v)?;
            Ok((used, v))
        })?;
        self.sync()?;
        self.set_fileset_spaces(&v);
        Ok(used)
    }

    pub(crate) fn set_fileset_spaces(&mut self, v: &[FilesetEntry]) {
        if let Some(g) = self.geo_mut() {
            g.set_spaces(None, Some(super::snap::fileset_spaces(v)));
            g.set_unlinked_filesets(super::snap::unlinked_filesets(v));
        }
    }

    /// Every fileset.
    #[inline(never)]
    pub fn filesets(&mut self) -> Result<Vec<Fileset>, FsError> {
        self.ready()?;
        self.run(|c| {
            let entries = c.filesets()?;
            let mut out = Vec::with_capacity(entries.len());
            for e in &entries {
                let indep = e.flags & fset_flags::INDEPENDENT != 0;
                let unlinked = e.flags & fset_flags::UNLINKED != 0;
                let space = if e.id == 0 {
                    0
                } else if indep {
                    e.id
                } else if e.flags & fset_flags::EXPLICIT_SPACE != 0 {
                    e.inode_space
                } else {
                    c.geo.space_of_fileset(e.id)
                };
                let space_used = if indep && c.has_fileset_links {
                    c.space_inodes_used(e.id)?
                } else {
                    0
                };
                let jpath = c.junction_rel_path(e)?;
                out.push(Fileset {
                    id: e.id,
                    name: name_of(e),
                    independent: indep,
                    unlinked,
                    deleting: e.flags & fset_flags::DELETING != 0,
                    root_ino: e.root_ino,
                    parent: e.parent,
                    inode_space: space,
                    max_inodes: e.max_inodes,
                    space_used_inodes: space_used,
                    junction_dir: e.junction_dir,
                    junction_path: jpath,
                    created_ns: e.created_ns,
                });
            }
            Ok(out)
        })
    }

    /// Delete fileset `name` (`mmdelfileset`, §16.2): runs resumable steps
    /// until complete.
    pub fn fileset_delete(&mut self, name: &[u8]) -> Result<(), FsError> {
        while !self.fileset_delete_step(name)? {}
        Ok(())
    }

    /// One bounded, crash-resumable step of deleting fileset `name` (§16.2);
    /// returns `true` once the fileset and all of its inodes are gone.
    ///
    /// - An *empty linked* fileset turns its root back into an ordinary
    ///   directory of the parent fileset; a non-empty linked fileset fails
    ///   with `NotEmpty` (unlink it first).
    /// - An *unlinked* fileset (empty or non-empty) marks `DELETING` under
    ///   the barrier in `XW`, then removes entries bottom-up from its root
    ///   directory and sweeps `UsedFlagged` orphans under the barrier in `RO`
    ///   (falling back to a bounded inode-map scan only if needed), and
    ///   finally purges `root_ino` and removes the entry under the barrier
    ///   in `XW`.
    #[inline(never)]
    pub fn fileset_delete_step(&mut self, name: &[u8]) -> Result<bool, FsError> {
        self.ready()?;
        check_fset_name(name)?;
        let (n_reg, block_shift) = {
            let g = self.geometry().ok_or(FsError::Stale)?;
            (g.n_ino_regions, g.block_shift)
        };
        let max_ino = u64::from(n_reg) * u64::from(INOS_PER_REGION);
        let res = self.fileset_delete_step_inner(name, n_reg, block_shift, max_ino);
        if let Err(ref e) = res
            && !matches!(
                e,
                FsError::Need
                    | FsError::NeedTok
                    | FsError::NeedDisk
                    | FsError::NeedCommit
                    | FsError::NeedDrain
                    | FsError::NeedAlloc
            )
        {
            self.del_scan = None;
        }
        res
    }

    #[inline(never)]
    fn fileset_delete_step_inner(
        &mut self,
        name: &[u8],
        n_reg: u32,
        block_shift: u8,
        max_ino: u64,
    ) -> Result<bool, FsError> {
        let (e, has_fset_quota) = self.run(|c| {
            let v = c.filesets()?;
            let i = v
                .iter()
                .position(|e| name_of(e) == name && e.id != 0)
                .ok_or(FsError::NoEnt)?;
            let e = *v.get(i).ok_or(FsError::Corrupt)?;
            check_deletable_fileset(c, &v, &e)?;
            let fq = c.fileset_inodes_used(e.id)?.is_some();
            Ok((e, fq))
        })?;
        // Legacy / convenience path: empty linked fileset demotes root_ino.
        if e.flags & fset_flags::UNLINKED == 0 {
            let has_space_ledger = e.flags & fset_flags::INDEPENDENT != 0
                && self.has_fileset_links()
                && e.flags & fset_flags::EXPLICIT_SPACE != 0;
            if has_space_ledger || has_fset_quota {
                self.del_scan = None;
                return self.fileset_delete_linked(name, None);
            }
            // Without a per-fileset or per-space inode ledger (dependent
            // fileset with quotas off, or pre-level-11 independent fileset
            // with quotas off), verify in bounded read-only steps that no
            // `UsedFlagged` orphans still belong to `e.id`, guarded by
            // `root_ino.change_count` across the final `barrier XW` step.
            let need_init = self
                .del_scan
                .as_ref()
                .is_none_or(|s| !s.linked || s.fset_id != e.id);
            if need_init {
                let root_change = self.run(|c| {
                    if !c.dir_is_empty(e.root_ino)? {
                        return Err(FsError::NotEmpty);
                    }
                    Ok(c.inode(e.root_ino)?.change_count)
                })?;
                self.del_scan = Some(Box::new(DelScan {
                    fset_id: e.id,
                    linked: true,
                    root_change,
                    orphan_cursor: sysino::FIRST_USER,
                    orphan_done: false,
                    ..DelScan::default()
                }));
            }
            let (orphan_done, root_change) = {
                let s = self.del_scan.as_ref().ok_or(FsError::Corrupt)?;
                (s.orphan_done, s.root_change)
            };
            if !orphan_done {
                return self.fileset_delete_linked_orphan_check(
                    e.id,
                    e.root_ino,
                    n_reg,
                    block_shift,
                    max_ino,
                );
            }
            return self.fileset_delete_linked(name, Some(root_change));
        }
        // Step 1: mark `DELETING` under `barrier XW` (and fast-skip empty independent spaces).
        if e.flags & fset_flags::DELETING == 0 {
            self.del_scan = None;
            return self.fileset_delete_begin(name, max_ino);
        }
        // Initialize or synchronize transient scan state for this `DELETING` fileset.
        let need_init = self
            .del_scan
            .as_ref()
            .is_none_or(|s| s.linked || s.fset_id != e.id);
        if need_init {
            let skip_all = e.del_cursor >= max_ino;
            let start = e.del_cursor.max(sysino::FIRST_USER);
            self.del_scan = Some(Box::new(DelScan {
                fset_id: e.id,
                linked: false,
                root_change: 0,
                dir_stack: if skip_all {
                    Vec::new()
                } else {
                    alloc::vec![e.root_ino]
                },
                tree_done: skip_all,
                orphan_cursor: sysino::FIRST_USER,
                orphan_done: skip_all,
                need_full_scan: if skip_all { Some(false) } else { None },
                full_cursor: start,
                last_ckpt: start,
                need_ckpt: false,
                pending: VecDeque::new(),
                ready_finish: skip_all,
            }));
        } else if let Some(scan) = self.del_scan.as_mut()
            && e.del_cursor > scan.full_cursor
        {
            scan.full_cursor = e.del_cursor;
            scan.last_ckpt = e.del_cursor;
            scan.pending.retain(|&ino| ino >= e.del_cursor);
            if e.del_cursor >= max_ino {
                scan.tree_done = true;
                scan.dir_stack.clear();
                scan.orphan_done = true;
                scan.need_full_scan = Some(false);
                scan.ready_finish = true;
            }
        }
        // Dispatch exactly ONE bounded sub-step per `fileset_delete_step` call so
        // kernel `TESS_RUN` releases `tess_tokset` and `s->lock` between steps.
        let (tree_done, pending_nonempty, orphan_done, need_full, need_ckpt, ready_finish) = {
            let s = self.del_scan.as_ref().ok_or(FsError::Corrupt)?;
            (
                s.tree_done,
                !s.pending.is_empty(),
                s.orphan_done,
                s.need_full_scan,
                s.need_ckpt,
                s.ready_finish,
            )
        };
        if !tree_done {
            return self.fileset_delete_tree_step(e.id);
        }
        if pending_nonempty {
            return self.fileset_delete_purge_batch(name, e.id, need_full == Some(true));
        }
        if !orphan_done {
            return self.fileset_delete_scan_batch(
                e.id,
                e.root_ino,
                n_reg,
                block_shift,
                max_ino,
                true,
            );
        }
        if need_full.is_none() {
            return self.fileset_delete_decide_fallback(&e);
        }
        if need_full == Some(true) && !ready_finish {
            if need_ckpt {
                return self.fileset_delete_ckpt(name, e.id);
            }
            return self.fileset_delete_scan_batch(
                e.id,
                e.root_ino,
                n_reg,
                block_shift,
                max_ino,
                false,
            );
        }
        self.fileset_delete_finish(name, max_ino)
    }

    /// Bounded read-only `UsedFlagged` orphan check for a linked fileset that
    /// lacks a dedicated space or fileset quota ledger; fails with `Busy` if
    /// any unreaped orphan still belongs to `fset_id`.
    #[inline(never)]
    fn fileset_delete_linked_orphan_check(
        &mut self,
        fset_id: u32,
        root_ino: u64,
        n_reg: u32,
        block_shift: u8,
        max_ino: u64,
    ) -> Result<bool, FsError> {
        let start = self
            .del_scan
            .as_ref()
            .ok_or(FsError::Corrupt)?
            .orphan_cursor
            .max(sysino::FIRST_USER);
        if start >= max_ino {
            if let Some(scan) = self.del_scan.as_mut() {
                scan.orphan_done = true;
            }
            return Ok(false);
        }
        let first_r = u32::try_from(start / u64::from(INOS_PER_REGION))
            .unwrap_or(u32::MAX)
            .min(n_reg);
        let max_r =
            ((self.cache_cap() / 4) >> block_shift).clamp(1, FSET_DEL_SCAN_REGIONS as usize) as u32;
        let end_r = first_r.saturating_add(max_r).min(n_reg);
        let next_cur = self.run(|c| {
            let mut scanned = 0usize;
            let mut next_cur = u64::from(end_r) * u64::from(INOS_PER_REGION);
            'regions: for r in first_r..end_r {
                let rem = FSET_DEL_SCAN_INODES.saturating_sub(scanned);
                if rem == 0 {
                    next_cur = u64::from(r) * u64::from(INOS_PER_REGION);
                    break;
                }
                let reg_from = if r == first_r {
                    start
                } else {
                    u64::from(r) * u64::from(INOS_PER_REGION)
                };
                let candidates = c.ino_flagged_from_limit(r, reg_from, rem)?;
                for ino in candidates {
                    scanned += 1;
                    if ino != root_ino
                        && let Some(d) = c.raw_inode(ino)?
                        && d.fileset == fset_id
                    {
                        return Err(FsError::Busy);
                    }
                    if scanned >= FSET_DEL_SCAN_INODES {
                        next_cur = ino + 1;
                        break 'regions;
                    }
                }
            }
            Ok(next_cur)
        })?;
        if let Some(scan) = self.del_scan.as_mut() {
            scan.orphan_cursor = next_cur;
            if next_cur >= max_ino {
                scan.orphan_done = true;
            }
        }
        Ok(false)
    }

    #[inline(never)]
    fn fileset_delete_linked(
        &mut self,
        name: &[u8],
        expected_root_change: Option<u64>,
    ) -> Result<bool, FsError> {
        // Fold local uncommitted space/quota ledger deltas before inspecting usage.
        self.sync()?;
        let v = self.freeing(|f| {
            f.run(|c| {
                c.need(barrier_key(), Mode::Xw)?;
                let mut v = c.filesets()?;
                let i = v
                    .iter()
                    .position(|e| name_of(e) == name && e.id != 0)
                    .ok_or(FsError::NoEnt)?;
                let e = *v.get(i).ok_or(FsError::Corrupt)?;
                check_deletable_fileset(c, &v, &e)?;
                if e.flags & fset_flags::UNLINKED != 0 {
                    return Err(FsError::Inval);
                }
                if !c.dir_is_empty(e.root_ino)? {
                    return Err(FsError::NotEmpty);
                }
                let mut d = c.inode(e.root_ino)?;
                if expected_root_change.is_some_and(|want| d.change_count != want) {
                    return Err(FsError::Busy);
                }
                if e.flags & fset_flags::INDEPENDENT != 0
                    && c.has_fileset_links
                    && e.flags & fset_flags::EXPLICIT_SPACE != 0
                    && c.space_inodes_used(e.id)? > 1
                {
                    return Err(FsError::Busy);
                }
                if c.fileset_inodes_used(e.id)?.is_some_and(|u| u > 1) {
                    return Err(FsError::Busy);
                }
                v.remove(i);
                d.fileset = e.parent;
                d.flags &= !iflags::FSET_ROOT;
                c.put_inode(e.root_ino, &d)?;
                if e.flags & fset_flags::INDEPENDENT != 0 {
                    c.clear_space_ledger(e.id)?;
                }
                c.put_filesets(&v)?;
                Ok(v)
            })
        })?;
        self.sync()?;
        self.set_fileset_spaces(&v);
        self.del_scan = None;
        Ok(true)
    }

    #[inline(never)]
    fn fileset_delete_begin(&mut self, name: &[u8], max_ino: u64) -> Result<bool, FsError> {
        // Fold local uncommitted space ledger deltas before inspecting space usage.
        self.sync()?;
        let v = self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let mut v = c.filesets()?;
            let i = v
                .iter()
                .position(|e| name_of(e) == name && e.id != 0)
                .ok_or(FsError::NoEnt)?;
            let e = *v.get(i).ok_or(FsError::Corrupt)?;
            check_deletable_fileset(c, &v, &e)?;
            if e.flags & fset_flags::UNLINKED == 0 {
                return Err(FsError::Inval);
            }
            if e.flags & fset_flags::DELETING != 0 {
                return Ok(v);
            }
            let skip_scan = e.flags & fset_flags::INDEPENDENT != 0
                && c.has_fileset_links
                && e.flags & fset_flags::EXPLICIT_SPACE != 0
                && c.space_inodes_used(e.id)? <= 1
                && match c.raw_inode(e.root_ino)? {
                    Some(rd) if rd.is_dir() => c.dir_is_empty(e.root_ino)?,
                    None => true,
                    Some(_) => false,
                };
            let slot = v.get_mut(i).ok_or(FsError::Corrupt)?;
            slot.flags |= fset_flags::DELETING;
            slot.del_cursor = if skip_scan {
                max_ino
            } else {
                sysino::FIRST_USER
            };
            c.put_filesets(&v)?;
            Ok(v)
        })?;
        self.sync()?;
        self.set_fileset_spaces(&v);
        Ok(false)
    }

    /// Remove up to `FSET_DEL_PURGE_INODES` entries or `FSET_DEL_BLOCKS` blocks
    /// bottom-up from the directory at the top of `del_scan.dir_stack`, under
    /// `barrier RO` (§16.2).
    #[inline(never)]
    fn fileset_delete_tree_step(&mut self, fset_id: u32) -> Result<bool, FsError> {
        let Some(&cur_dir) = self.del_scan.as_ref().and_then(|s| s.dir_stack.last()) else {
            if let Some(s) = self.del_scan.as_mut() {
                s.tree_done = true;
            }
            return Ok(false);
        };
        enum TreeAction {
            Pop,
            Continue,
            Descend(u64),
            Fallback,
        }
        let action = self.freeing(|f| {
            f.run(|c| {
                let Some(cur_d) = c.raw_inode(cur_dir)? else {
                    return Ok(TreeAction::Pop);
                };
                if !cur_d.is_dir() || cur_d.fileset != fset_id {
                    return Ok(TreeAction::Pop);
                }
                let (entries, _) = c.dir_read(cur_dir, 0, FSET_DEL_PURGE_INODES)?;
                if entries.is_empty() {
                    return Ok(TreeAction::Pop);
                }
                let mut left_blocks = FSET_DEL_BLOCKS;
                let mut done_inos = 0usize;
                for ent in &entries {
                    let Some(child) = c.raw_inode(ent.ino)? else {
                        c.rec_for_change(cur_dir)?;
                        c.dir_remove(cur_dir, &ent.name)?;
                        done_inos += 1;
                        if done_inos >= FSET_DEL_PURGE_INODES {
                            break;
                        }
                        continue;
                    };
                    if child.fileset != fset_id {
                        return Ok(TreeAction::Fallback);
                    }
                    if child.is_dir() {
                        if !c.dir_is_empty(ent.ino)? {
                            return Ok(TreeAction::Descend(ent.ino));
                        }
                        let freed_all = free_fset_inode_blocks(c, ent.ino, &mut left_blocks)?;
                        c.rec_for_change(cur_dir)?;
                        c.dir_remove(cur_dir, &ent.name)?;
                        let mut p = c.inode(cur_dir)?;
                        if p.nlink > 2 {
                            p.nlink -= 1;
                            c.put_inode(cur_dir, &p)?;
                        }
                        if freed_all {
                            finish_purge_fset_inode(c, ent.ino)?;
                        } else {
                            // Empty directory with >512 blocks: detach as an orphan
                            // so the `UsedFlagged` sweep frees its remaining blocks
                            // without re-calling `dir_is_empty` on a partially freed dir.
                            c.rec_for_change(ent.ino)?;
                            let mut ch = c.inode(ent.ino)?;
                            ch.nlink = 0;
                            c.put_inode(ent.ino, &ch)?;
                            c.set_orphan(ent.ino, true)?;
                            break;
                        }
                    } else if child.nlink > 1 {
                        c.rec_for_change(cur_dir)?;
                        c.dir_remove(cur_dir, &ent.name)?;
                        c.rec_for_change(ent.ino)?;
                        let mut ch = c.inode(ent.ino)?;
                        ch.nlink = ch.nlink.saturating_sub(1);
                        c.put_inode(ent.ino, &ch)?;
                    } else {
                        if !free_fset_inode_blocks(c, ent.ino, &mut left_blocks)? {
                            break;
                        }
                        c.rec_for_change(cur_dir)?;
                        c.dir_remove(cur_dir, &ent.name)?;
                        finish_purge_fset_inode(c, ent.ino)?;
                    }
                    done_inos += 1;
                    if done_inos >= FSET_DEL_PURGE_INODES || left_blocks == 0 {
                        break;
                    }
                }
                Ok(TreeAction::Continue)
            })
        })?;
        if let Some(scan) = self.del_scan.as_mut() {
            match action {
                TreeAction::Pop => {
                    scan.dir_stack.pop();
                    if scan.dir_stack.is_empty() {
                        scan.tree_done = true;
                    }
                }
                TreeAction::Descend(child) => {
                    if scan.dir_stack.len() >= FSET_DEL_MAX_DEPTH || scan.dir_stack.contains(&child)
                    {
                        scan.dir_stack.clear();
                        scan.tree_done = true;
                        scan.need_full_scan = Some(true);
                    } else {
                        scan.dir_stack.push(child);
                    }
                }
                TreeAction::Fallback => {
                    scan.dir_stack.clear();
                    scan.tree_done = true;
                    scan.need_full_scan = Some(true);
                }
                TreeAction::Continue => {}
            }
        }
        Ok(false)
    }

    /// Read-only bounded scan under `barrier RO` for either `UsedFlagged`
    /// orphans (`flagged_only = true`) or the full-map fallback (`false`).
    #[inline(never)]
    fn fileset_delete_scan_batch(
        &mut self,
        fset_id: u32,
        root_ino: u64,
        n_reg: u32,
        block_shift: u8,
        max_ino: u64,
        flagged_only: bool,
    ) -> Result<bool, FsError> {
        let start = {
            let scan = self.del_scan.as_ref().ok_or(FsError::Corrupt)?;
            if flagged_only {
                scan.orphan_cursor.max(sysino::FIRST_USER)
            } else {
                scan.full_cursor.max(sysino::FIRST_USER)
            }
        };
        if start >= max_ino {
            if let Some(scan) = self.del_scan.as_mut() {
                if flagged_only {
                    scan.orphan_done = true;
                } else {
                    scan.ready_finish = true;
                }
            }
            return Ok(false);
        }
        let first_r = u32::try_from(start / u64::from(INOS_PER_REGION))
            .unwrap_or(u32::MAX)
            .min(n_reg);
        let max_r =
            ((self.cache_cap() / 4) >> block_shift).clamp(1, FSET_DEL_SCAN_REGIONS as usize) as u32;
        let end_r = first_r.saturating_add(max_r).min(n_reg);
        let (matched, next_cur) = self.run(|c| {
            let mut scanned = 0usize;
            let mut matched = Vec::new();
            let mut next_cur = u64::from(end_r) * u64::from(INOS_PER_REGION);
            'regions: for r in first_r..end_r {
                let rem = FSET_DEL_SCAN_INODES.saturating_sub(scanned);
                if rem == 0 {
                    next_cur = u64::from(r) * u64::from(INOS_PER_REGION);
                    break;
                }
                let reg_from = if r == first_r {
                    start
                } else {
                    u64::from(r) * u64::from(INOS_PER_REGION)
                };
                let candidates = if flagged_only {
                    c.ino_flagged_from_limit(r, reg_from, rem)?
                } else {
                    c.ino_used_from_limit(r, reg_from, rem)?
                };
                for ino in candidates {
                    scanned += 1;
                    if ino != root_ino
                        && let Some(d) = c.raw_inode(ino)?
                        && d.fileset == fset_id
                    {
                        matched.push(ino);
                    }
                    if scanned >= FSET_DEL_SCAN_INODES || matched.len() >= FSET_DEL_PURGE_INODES {
                        next_cur = ino + 1;
                        break 'regions;
                    }
                }
            }
            Ok((matched, next_cur))
        })?;
        if let Some(scan) = self.del_scan.as_mut() {
            if flagged_only {
                scan.orphan_cursor = next_cur;
                if !matched.is_empty() {
                    scan.pending.extend(matched);
                } else if next_cur >= max_ino {
                    scan.orphan_done = true;
                }
            } else {
                scan.full_cursor = next_cur;
                if !matched.is_empty() {
                    scan.pending.extend(matched);
                } else if next_cur >= max_ino {
                    scan.ready_finish = true;
                } else if next_cur.saturating_sub(scan.last_ckpt) >= FSET_DEL_CKPT_STRIDE {
                    scan.need_ckpt = true;
                }
            }
        }
        Ok(false)
    }

    /// Purge up to `FSET_DEL_PURGE_INODES` queued inodes under `barrier RO`,
    /// persisting `del_cursor` when running the fallback scan.
    #[inline(never)]
    fn fileset_delete_purge_batch(
        &mut self,
        name: &[u8],
        fset_id: u32,
        persist_cursor: bool,
    ) -> Result<bool, FsError> {
        let mut batch = [0u64; FSET_DEL_PURGE_INODES];
        let (batch_len, next_after_batch) = {
            let scan = self.del_scan.as_ref().ok_or(FsError::Corrupt)?;
            let len = scan.pending.len().min(FSET_DEL_PURGE_INODES);
            for (dst, &ino) in batch.iter_mut().zip(scan.pending.iter().take(len)) {
                *dst = ino;
            }
            let next = scan.pending.get(len).copied().unwrap_or(scan.full_cursor);
            (len, next)
        };
        if batch_len == 0 {
            return Ok(false);
        }
        let (done_cnt, new_cur) = self.freeing(|f| {
            f.run(|c| {
                let mut v = c.filesets()?;
                let i = v
                    .iter()
                    .position(|e| name_of(e) == name && e.id == fset_id)
                    .ok_or(FsError::NoEnt)?;
                let e = *v.get(i).ok_or(FsError::Corrupt)?;
                if e.flags & (fset_flags::UNLINKED | fset_flags::DELETING)
                    != (fset_flags::UNLINKED | fset_flags::DELETING)
                {
                    return Err(FsError::Inval);
                }
                let mut left_blocks = FSET_DEL_BLOCKS;
                let mut done_cnt = 0usize;
                let mut cursor_out = next_after_batch;
                for (idx, &ino) in batch.iter().take(batch_len).enumerate() {
                    let Some(d) = c.raw_inode(ino)? else {
                        done_cnt = idx + 1;
                        continue;
                    };
                    if d.fileset != fset_id {
                        done_cnt = idx + 1;
                        continue;
                    }
                    if !purge_fset_inode(c, ino, &mut left_blocks)? {
                        cursor_out = ino;
                        break;
                    }
                    done_cnt = idx + 1;
                    if left_blocks == 0 {
                        cursor_out = batch.get(done_cnt).copied().unwrap_or(next_after_batch);
                        break;
                    }
                }
                let new_cur = if persist_cursor {
                    let slot = v.get_mut(i).ok_or(FsError::Corrupt)?;
                    let c_next = slot.del_cursor.max(cursor_out);
                    slot.del_cursor = c_next;
                    c.put_filesets(&v)?;
                    c_next
                } else {
                    e.del_cursor
                };
                Ok((done_cnt, new_cur))
            })
        })?;
        if let Some(scan) = self.del_scan.as_mut() {
            for _ in 0..done_cnt {
                scan.pending.pop_front();
            }
            if persist_cursor {
                scan.last_ckpt = scan.last_ckpt.max(new_cur);
            }
        }
        Ok(false)
    }

    /// Decide whether a bounded full inode-map fallback scan is needed after
    /// tree deletion and the `UsedFlagged` orphan sweep complete.
    #[inline(never)]
    fn fileset_delete_decide_fallback(&mut self, e: &FilesetEntry) -> Result<bool, FsError> {
        let need_fallback = if e.flags & fset_flags::INDEPENDENT != 0 {
            if self.has_fileset_links() && e.flags & fset_flags::EXPLICIT_SPACE != 0 {
                // Fold local ledger deltas from tree/orphan frees before checking.
                self.sync()?;
                let used = self.run(|c| c.space_inodes_used(e.id))?;
                used > 1
            } else {
                true
            }
        } else {
            self.sync()?;
            self.run(|c| c.fileset_inodes_used(e.id))?
                .is_some_and(|used| used > 1)
        };
        if let Some(scan) = self.del_scan.as_mut() {
            scan.need_full_scan = Some(need_fallback);
            if !need_fallback {
                scan.ready_finish = true;
            }
        }
        Ok(false)
    }

    /// Periodically checkpoint `full_cursor` to `FSETTAB` during a fallback scan.
    #[inline(never)]
    fn fileset_delete_ckpt(&mut self, name: &[u8], fset_id: u32) -> Result<bool, FsError> {
        let cur = self.del_scan.as_ref().ok_or(FsError::Corrupt)?.full_cursor;
        let saved = self.run(|c| {
            let mut v = c.filesets()?;
            let i = v
                .iter()
                .position(|e| name_of(e) == name && e.id == fset_id)
                .ok_or(FsError::NoEnt)?;
            let slot = v.get_mut(i).ok_or(FsError::Corrupt)?;
            let next = slot.del_cursor.max(cur);
            slot.del_cursor = next;
            c.put_filesets(&v)?;
            Ok(next)
        })?;
        if let Some(scan) = self.del_scan.as_mut() {
            scan.last_ckpt = scan.last_ckpt.max(saved);
            scan.need_ckpt = false;
        }
        Ok(false)
    }

    /// Final step under `barrier XW`: purge `root_ino`, clear space ledgers,
    /// remove the entry from `FSETTAB`, and sync.
    #[inline(never)]
    fn fileset_delete_finish(&mut self, name: &[u8], max_ino: u64) -> Result<bool, FsError> {
        self.sync()?;
        let (done, v) = self.freeing(|f| {
            f.run(|c| {
                c.need(barrier_key(), Mode::Xw)?;
                let mut v = c.filesets()?;
                let i = v
                    .iter()
                    .position(|e| name_of(e) == name && e.id != 0)
                    .ok_or(FsError::NoEnt)?;
                let e = *v.get(i).ok_or(FsError::Corrupt)?;
                check_deletable_fileset(c, &v, &e)?;
                if e.flags & (fset_flags::UNLINKED | fset_flags::DELETING)
                    != (fset_flags::UNLINKED | fset_flags::DELETING)
                {
                    return Err(FsError::Inval);
                }
                let has_root = c.raw_inode(e.root_ino)?.is_some();
                let expected = u64::from(has_root);
                if e.flags & fset_flags::INDEPENDENT != 0
                    && c.has_fileset_links
                    && e.flags & fset_flags::EXPLICIT_SPACE != 0
                    && c.space_inodes_used(e.id)? > expected
                {
                    return Err(FsError::Busy);
                }
                if c.fileset_inodes_used(e.id)?.is_some_and(|u| u > expected) {
                    return Err(FsError::Busy);
                }
                let mut left_blocks = FSET_DEL_BLOCKS;
                if has_root && !purge_fset_inode(c, e.root_ino, &mut left_blocks)? {
                    let slot = v.get_mut(i).ok_or(FsError::Corrupt)?;
                    slot.del_cursor = max_ino;
                    c.put_filesets(&v)?;
                    return Ok((false, v));
                }
                if e.flags & fset_flags::INDEPENDENT != 0 {
                    c.clear_space_ledger(e.id)?;
                }
                v.remove(i);
                c.put_filesets(&v)?;
                Ok((true, v))
            })
        })?;
        self.sync()?;
        self.set_fileset_spaces(&v);
        if done {
            self.del_scan = None;
        }
        Ok(done)
    }

    /// Fileset of inode `ino`.
    pub fn fileset_of(&mut self, ino: u64) -> Result<u32, FsError> {
        self.ready()?;
        self.run(|c| Ok(c.inode(ino)?.fileset))
    }

    /// Whether `ino` belongs to an unlinked (or deleting) fileset (§16.2).
    pub fn is_unlinked_ino(&mut self, ino: u64) -> Result<bool, FsError> {
        self.ready()?;
        if ino < sysino::FIRST_USER {
            return Ok(false);
        }
        self.run(|c| {
            let d = c.inode(ino)?;
            Ok(c.geo.is_fileset_unlinked(d.fileset))
        })
    }
}

#[inline(never)]
fn check_deletable_fileset<L: crate::sync::LockBackend>(
    c: &Ctx<'_, L>,
    v: &[FilesetEntry],
    e: &FilesetEntry,
) -> Result<(), FsError> {
    if c.geo.snaps.iter().any(|s| s.space == e.id) {
        return Err(FsError::Busy);
    }
    let spaces = super::snap::fileset_spaces(v);
    let sp_of = |fid: u32| {
        spaces
            .binary_search_by_key(&fid, |(x, _)| *x)
            .ok()
            .and_then(|idx| spaces.get(idx))
            .map_or(0, |(_, s)| *s)
    };
    if v.iter().any(|ch| {
        ch.id != 0
            && ch.id != e.id
            && (ch.parent == e.id
                || (e.flags & fset_flags::INDEPENDENT != 0 && sp_of(ch.id) == e.id))
    }) {
        return Err(FsError::Busy);
    }
    Ok(())
}

/// Free up to `*left_blocks` blocks of `ino` (preserving CoW shadow copies for
/// snapshots). Returns `true` when no mapped data/dir blocks remain.
#[inline(never)]
fn free_fset_inode_blocks<L: crate::sync::LockBackend>(
    c: &mut Ctx<'_, L>,
    ino: u64,
    left_blocks: &mut u64,
) -> Result<bool, FsError> {
    c.rec_for_change(ino)?;
    let d = c.inode(ino)?;
    if d.flags & iflags::INLINE_DATA == 0 {
        c.free_range_budget(ino, 0, u64::MAX, left_blocks)?;
        if *left_blocks == 0 && c.next_mapped(ino, 0)?.is_some() {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Free xattr block, clear `ORPHAN`, zero the inode record (updating quota and
/// space ledgers via `put_inode`), and release the bitmap slot.
#[inline(never)]
fn finish_purge_fset_inode<L: crate::sync::LockBackend>(
    c: &mut Ctx<'_, L>,
    ino: u64,
) -> Result<(), FsError> {
    c.rec_for_change(ino)?;
    c.free_xattr_block(ino)?;
    let mut d = c.inode(ino)?;
    if d.flags & iflags::ORPHAN != 0 {
        c.set_orphan(ino, false)?;
        d = c.inode(ino)?;
    }
    d.mode = 0;
    d.nlink = 0;
    d.size = 0;
    d.levels = 0;
    d.flags = 0;
    d.xattr_len = 0;
    c.put_inode(ino, &d)?;
    let rec = c.rec_mut(ino)?;
    inode::tail_mut(rec)?.fill(0);
    inode::reseal_record(rec)?;
    c.free_ino(ino)?;
    Ok(())
}

/// Free up to `*left_blocks` blocks of `ino` and, once empty, free the inode
/// record and its bitmap slot (preserving CoW shadow copies for snapshots).
/// Returns `true` when `ino` is completely freed, `false` if more blocks remain.
#[inline(never)]
fn purge_fset_inode<L: crate::sync::LockBackend>(
    c: &mut Ctx<'_, L>,
    ino: u64,
    left_blocks: &mut u64,
) -> Result<bool, FsError> {
    if !free_fset_inode_blocks(c, ino, left_blocks)? {
        return Ok(false);
    }
    finish_purge_fset_inode(c, ino)?;
    Ok(true)
}

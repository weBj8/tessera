//! Consistency check (§18.5): walks every allocated inode, its block map
//! and directory entries, and compares them with the inode and block
//! allocation maps and the link counts.
//!
//! Run on a mounted [`Fs`] that no other node changes (offline fsck,
//! after the journal was replayed by the mount). With `repair`, the safe
//! fixes are made in transactions like any other change: leaked blocks and
//! inodes are freed, referenced blocks marked used, link counts and
//! inode map states corrected. Damage that needs a decision (a block
//! referenced twice, entries naming free inodes) is reported only.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use tess_format::inode::{DiskInode, mode};
use tess_format::inomap::InoState;

use super::geo::sysino;
use super::mkfs::DESC_AREA;
use super::ops::Fs;
use super::{FsError, ftype_of};

/// Findings of a check.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub inodes: u64,
    pub dirs: u64,
    pub blocks: u64,
    /// Orphans: inodes without links still allocated (open somewhere
    /// when unlinked, or left by a crash). Freed by the next mount; with
    /// `repair` (the check runs unmounted) right away.
    pub orphans: u64,
    /// Every problem found, one line each.
    pub problems: Vec<String>,
    /// Problems fixed (with `repair`).
    pub repaired: u64,
}

impl Report {
    pub fn clean(&self) -> bool {
        self.problems.is_empty()
    }
}

/// An inode as the check sees it.
#[derive(Debug, Clone)]
struct Ino {
    d: DiskInode,
    /// Links found in directory entries (`..` counts for directories).
    links: u32,
    /// Map state.
    state: InoState,
}

/// What steps 1 to 3 found: the report so far, repairs, the inodes.
type Steps13 = (Report, Vec<Fix>, BTreeMap<u64, Ino>);

/// A repair decided by the check, applied once every read is done.
#[derive(Debug, Clone)]
enum Fix {
    MapFree(u64),
    Nlink(u64, DiskInode),
    SetSubMask(u32, u64, u32),
    FreeInode(u64, DiskInode),
}

/// Indirect blocks one window of a block map walk reads at most (fsck).
const REFS_WINDOW: u32 = 64;

/// What a check found so far, kept across its `Need` retries (the disks
/// do not change: the check runs unmounted everywhere). Each retry used to
/// walk everything again; with more metadata than the cache holds, the
/// reads of one pass evicted those of the last and the check never ended.
type BlockRef = (tess_format::addr::DiskAddr, u16, u8);

#[derive(Debug, Default)]
pub struct Memo {
    ino_states: BTreeMap<u32, Vec<(u64, InoState)>>,
    inodes: BTreeMap<u64, Option<DiskInode>>,
    dirents: BTreeMap<u64, Vec<super::dir::DirEntryOut>>,
    /// Directories read in part: the position to go on from and the
    /// entries so far (a large directory is read over several rounds; from
    /// the start each time, its first blocks were evicted again before
    /// its last ones came, and the check never ended).
    dir_partial: BTreeMap<u64, (u64, Vec<super::dir::DirEntryOut>)>,
    refs: BTreeMap<u64, Vec<BlockRef>>,
    /// Block maps walked in part: the logical block to go on from and the
    /// references so far.
    refs_partial: BTreeMap<u64, (u64, Vec<BlockRef>)>,
    used: BTreeMap<(u32, u32), Vec<(u64, u32)>>,
    /// The step the last round stopped in (progress reports).
    step: u8,
    /// Whether the file system keeps quotas (§16.3), read once: later
    /// reads evict the quota file's record.
    quota_on: Option<bool>,
    /// Fileset table entries, read once in steps 1–3.
    filesets: Option<Vec<tess_format::systab::FilesetEntry>>,
    /// Recorded quota usage per kind, as read.
    quota: [Option<BTreeMap<u32, (u64, u64)>>; 3],
    /// Ledger blocks per kind and what each charged, read a block at a
    /// time: every ledger of many owners does not fit in the cache.
    ledgers: [LedgerRead; 3],
    /// Recorded space inode usage (`kind::SPACE`) when `INCOMPAT_FILESET_LINKS` is set.
    space_quota: Option<BTreeMap<u32, (u64, u64)>>,
    space_ledger: LedgerRead,
    /// The outcome of steps 1 to 3 (inodes, namespace, link counts) once
    /// every read they need was done: later rounds (the block maps take
    /// many) start at step 4 instead of redoing them (most of fsck's time
    /// on a large file system).
    after3: Option<Steps13>,
    /// The outcome of step 4 (block references against the allocation
    /// maps): the quota recount after it reads ledgers over several
    /// rounds, each of which rebuilt every reference.
    after4: Option<(Report, Vec<Fix>)>,
}

/// The ledgers of one quota kind, as read so far by a check.
#[derive(Debug, Default)]
struct LedgerRead {
    blocks: Option<Vec<u64>>,
    usage: BTreeMap<u64, Vec<(u32, u64, u64)>>,
}

/// Collects misses: a check reads a lot, so instead of failing at the
/// first missing block (and restarting the whole check for each one), it
/// carries on and queues every read it can see, then fails once.
struct Need(bool);

impl Need {
    fn take<T>(&mut self, r: Result<T, FsError>) -> Result<Option<T>, FsError> {
        match r {
            Ok(v) => Ok(Some(v)),
            Err(FsError::Need) => {
                self.0 = true;
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    fn check(&self) -> Result<(), FsError> {
        if self.0 { Err(FsError::Need) } else { Ok(()) }
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// Check the whole file system (§18.5); with `repair`, fix what is
    /// safe to fix. Fails with `Need` until every metadata block it needs
    /// was read (call again after the I/O, like any operation).
    /// Progress of a check that is waiting for reads: the step it is in
    /// and what it found so far.
    pub fn fsck_progress(&self) -> Option<String> {
        let m = self.fsck_memo.as_ref()?;
        Some(format!(
            "step {}: {} inode regions, {} inodes, {} directories ({} in part), {} block maps, {} allocation maps",
            m.step,
            m.ino_states.len(),
            m.inodes.len(),
            m.dirents.len(),
            m.dir_partial.len(),
            m.refs.len(),
            m.used.len()
        ))
    }

    pub fn fsck(&mut self, repair: bool) -> Result<Report, FsError> {
        let mut memo = self.fsck_memo.take().unwrap_or_default();
        let r = self.fsck_pass(repair, &mut memo);
        if r == Err(FsError::Need) {
            self.fsck_memo = Some(memo);
        }
        r
    }

    /// Step 1 of fsck: every inode in use (out of line: the kernel's stack
    /// frame limit).
    #[inline(never)]
    fn fsck_step1(
        &mut self,
        geo: &super::geo::Geometry,
        memo: &mut Memo,
        need: &mut Need,
        inos: &mut BTreeMap<u64, Ino>,
        r: &mut Report,
        fixes: &mut Vec<Fix>,
    ) -> Result<(), FsError> {
        let mut used = Vec::new();
        for reg in 0..geo.n_ino_regions {
            if need.0 && self.reads_backlog_full() {
                break;
            }
            if let Some(v) = memo.ino_states.get(&reg) {
                used.extend(v.iter().copied());
            } else if let Some(v) = need.take(self.run(|c| c.ino_states(reg)))? {
                used.extend(v.iter().copied());
                memo.ino_states.insert(reg, v);
            }
        }
        memo.step = 1;
        need.check()?;
        for (ino, st) in used {
            if st == InoState::Reserved || ino < sysino::FIRST_USER && ino != sysino::ROOT {
                continue;
            }
            let got = match memo.inodes.get(&ino) {
                Some(v) => Ok(Some(*v)),
                None if need.0 && self.reads_backlog_full() => Ok(None),
                None => need.take(self.run(|c| c.raw_inode(ino))),
            };
            if let Ok(Some(v)) = &got {
                memo.inodes.insert(ino, *v);
            }
            match got {
                Ok(Some(Some(d))) => {
                    inos.insert(
                        ino,
                        Ino {
                            d,
                            links: 0,
                            state: st,
                        },
                    );
                }
                Ok(Some(None)) => {
                    r.problems
                        .push(format!("inode {ino}: in use in the inode map but free"));
                    fixes.push(Fix::MapFree(ino));
                }
                Ok(None) => {}
                Err(FsError::NeedTok) => return Err(FsError::NeedTok),
                Err(e) => r.problems.push(format!("inode {ino}: unreadable: {e}")),
            }
        }
        memo.step = 2;
        need.check()?;
        Ok(())
    }

    /// Steps 1 to 3 of a check: inodes, namespace, link counts.
    // Out of line: the kernel's stack frame limit.
    #[inline(never)]
    fn fsck_steps13(
        &mut self,
        geo: &super::geo::Geometry,
        memo: &mut Memo,
        need: &mut Need,
    ) -> Result<Steps13, FsError> {
        let mut r = Report::default();
        let mut fixes = Vec::new();
        // 1. Inode maps: every inode in use.
        let mut inos: BTreeMap<u64, Ino> = BTreeMap::new();
        self.fsck_step1(geo, memo, need, &mut inos, &mut r, &mut fixes)?;
        r.inodes = inos.len() as u64;
        // 2. Namespace: entries name allocated inodes of the right type.
        let dirs: Vec<u64> = inos
            .iter()
            .filter(|(_, i)| i.d.is_dir())
            .map(|(n, _)| *n)
            .collect();
        r.dirs = dirs.len() as u64;
        let mut entries = Vec::new();
        for &dir in &dirs {
            if let Some(v) = memo.dirents.get(&dir) {
                entries.extend(v.iter().cloned().map(|e| (dir, e)));
                continue;
            }
            if need.0 && self.reads_backlog_full() {
                continue;
            }
            let (mut pos, mut got) = memo.dir_partial.remove(&dir).unwrap_or_default();
            loop {
                match need.take(self.readdir(dir, pos, 256)) {
                    Ok(Some((v, end))) => {
                        if let Some(e) = v.last() {
                            pos = e.next;
                        }
                        got.extend(v);
                        if end {
                            entries.extend(got.iter().cloned().map(|e| (dir, e)));
                            memo.dirents.insert(dir, got);
                            break;
                        }
                    }
                    Ok(None) => {
                        memo.dir_partial.insert(dir, (pos, got));
                        break;
                    }
                    Err(FsError::NeedTok) => return Err(FsError::NeedTok),
                    Err(e) => {
                        r.problems.push(format!("directory {dir}: unreadable: {e}"));
                        break;
                    }
                }
            }
        }
        memo.step = 3;
        let fsets = match &memo.filesets {
            Some(v) => v.clone(),
            None => match need.take(self.run(|c| match c.inode(sysino::FSETTAB) {
                Ok(_) => c.filesets(),
                Err(FsError::Stale) => Ok(Vec::new()),
                Err(e) => Err(e),
            }))? {
                Some(v) => memo.filesets.insert(v).clone(),
                None => Vec::new(),
            },
        };
        need.check()?;
        let unlinked_roots = check_filesets(&fsets, &inos, &mut r);
        count_links(&dirs, &entries, &unlinked_roots, &mut inos, &mut r);
        // 3. Link counts and unreachable inodes.
        for (&ino, i) in &inos {
            let (want, have) = (i.links, i.d.nlink);
            let orphan = i.d.flags & tess_format::inode::iflags::ORPHAN != 0;
            if want == 0 && have == 0 && orphan && i.state == InoState::UsedFlagged {
                r.orphans += 1;
                fixes.push(Fix::FreeInode(ino, i.d));
                continue;
            }
            if want == 0 {
                r.problems.push(format!(
                    "inode {ino}: not linked from any directory (nlink {have})"
                ));
                fixes.push(Fix::FreeInode(ino, i.d));
            } else if have != want {
                r.problems.push(format!(
                    "inode {ino}: link count {have}, {want} links found"
                ));
                let mut d = i.d;
                d.nlink = want;
                fixes.push(Fix::Nlink(ino, d));
            }
            // A shift left by a crash (§10.5) is finished at mount.
            if i.state == InoState::UsedFlagged
                && i.d.shift.op == tess_format::inode::shift_op::NONE
            {
                r.problems
                    .push(format!("inode {ino}: flagged (orphan or damaged)"));
            }
            if i.d.flags & tess_format::inode::iflags::INLINE_DATA != 0 {
                let want_nsub = if i.d.xattr_blk.is_hole() {
                    0
                } else {
                    u64::from(geo.subs_per_block())
                };
                if i.d.nsub != want_nsub {
                    r.problems.push(format!(
                        "inode {ino}: inline data inode records nsub {}, expected {want_nsub}",
                        i.d.nsub
                    ));
                }
            }
        }
        Ok((r, fixes, inos))
    }

    // Out of line: the kernel's stack frame limit.
    #[inline(never)]
    fn fsck_pass(&mut self, repair: bool, memo: &mut Memo) -> Result<Report, FsError> {
        self.ready()?;
        // Boxed: the kernel's stack frame limit.
        let geo = alloc::boxed::Box::new(self.geometry().ok_or(FsError::Stale)?.clone());
        let mut need = Need(false);
        let (mut r, mut fixes, inos) = match memo.after3.clone() {
            Some(s) => s,
            None => {
                let s = self.fsck_steps13(&geo, memo, &mut need)?;
                memo.after3 = Some(s.clone());
                s
            }
        };
        if let Some((r4, f4)) = memo.after4.clone() {
            r = r4;
            fixes = f4;
        } else {
            // 4. Blocks: references against the allocation maps. Blocks of
            // unlinked inodes count as referenced: freeing the inode frees
            // them.
            let mut owners: Vec<u64> = inos.keys().copied().collect();
            owners.extend(sys_files(&geo));
            // Without quotas (§16.3) the quota files' records are free.
            if !self.fsck_quota_on(memo)? {
                owners.retain(|i| !QUOTA_FILES.contains(i));
            }
            'owners: for &ino in &owners {
                if memo.refs.contains_key(&ino) {
                    continue;
                }
                // A window at a time (a block map larger than the cache),
                // kept across rounds like a large directory.
                loop {
                    if need.0 && self.reads_backlog_full() {
                        break 'owners;
                    }
                    let from = memo.refs_partial.get(&ino).map_or(0, |p| p.0);
                    match need.take(self.run(|c| c.block_refs_from(ino, from, REFS_WINDOW))) {
                        Ok(Some((l, next))) => {
                            let e = memo.refs_partial.entry(ino).or_insert((0, Vec::new()));
                            e.1.extend(l);
                            match next {
                                Some(n) => e.0 = n,
                                None => {
                                    if let Some((_, v)) = memo.refs_partial.remove(&ino) {
                                        memo.refs.insert(ino, v);
                                    }
                                    break;
                                }
                            }
                        }
                        Ok(None) => break,
                        Err(FsError::NeedTok) => return Err(FsError::NeedTok),
                        Err(e) => {
                            r.problems
                                .push(format!("inode {ino}: block map unreadable: {e}"));
                            break;
                        }
                    }
                }
            }
            for reg in 0..geo.n_regions {
                for d in &geo.disks {
                    if memo.used.contains_key(&(reg, d.index)) {
                        continue;
                    }
                    if need.0 && self.reads_backlog_full() {
                        break;
                    }
                    if let Some(v) = need.take(self.run(|c| c.used_block_masks(reg, d.index)))? {
                        memo.used.insert((reg, d.index), v);
                    }
                }
            }
            memo.step = 4;
            need.check()?;
            memo.step = 5;
            // The memo stays as it is until the check ends: a read missing
            // below (snapshot lists, quota ledgers) must not throw away the
            // walk above, or the check starts over and never ends.
            let mut dead = BTreeMap::new();
            self.add_dead_lists(&geo, &mut dead)?;
            let mut marked: BTreeMap<(u32, u64), u32> = BTreeMap::new();
            for (&(_, disk), v) in &memo.used {
                for &(b, mask) in v {
                    marked.insert((disk, b), mask);
                }
            }
            let s_sub = geo.subs_per_block();
            let mut refs: BTreeMap<(u32, u64), (u32, u64)> = BTreeMap::new();
            for (&ino, list) in memo.refs.iter().chain(dead.iter()) {
                for &(a, nsub, lv) in list {
                    if lv == super::bmap::SAME_FG {
                        r.problems.push(format!(
                            "inode {ino}: block {}:{} has two copies in one failure group",
                            a.disk, a.sub
                        ));
                        continue;
                    }
                    let (b0, sub_off, n_blk) = match geo.addr_span(a, nsub) {
                        Ok(v) => v,
                        Err(_) => {
                            r.problems.push(format!(
                                "inode {ino}: block address {}:{} (nsub {nsub}) out of range",
                                a.disk, a.sub
                            ));
                            continue;
                        }
                    };
                    if n_blk == 1 {
                        let m = super::alloc::subblock_mask(sub_off, nsub, s_sub);
                        let entry = refs.entry((a.disk, b0)).or_insert((0, ino));
                        if entry.0 & m != 0 {
                            r.problems.push(format!(
                                "block {}:{b0}: referenced by inodes {} and {ino}",
                                a.disk, entry.1
                            ));
                        }
                        entry.0 |= m;
                    } else {
                        for j in 0..n_blk {
                            let b = b0 + j;
                            let entry = refs.entry((a.disk, b)).or_insert((0, ino));
                            if entry.0 != 0 {
                                r.problems.push(format!(
                                    "block {}:{b}: referenced by inodes {} and {ino}",
                                    a.disk, entry.1
                                ));
                            }
                            entry.0 = u32::MAX;
                        }
                    }
                }
            }
            // The inode file's first block (named by the descriptor) and the
            // descriptor areas.
            for (_, a) in geo.ifile_root.replicas() {
                refs.insert(
                    (a.disk, geo.addr_block(*a)?),
                    (u32::MAX, sysino::INODE_FILE),
                );
            }
            let reserved = DESC_AREA.div_ceil(geo.block_size() as u64);
            r.blocks = refs.len() as u64;
            for (&(disk, b), &(want_mask, _)) in &refs {
                let have_mask = marked.get(&(disk, b)).copied().unwrap_or(0);
                if (want_mask & !have_mask) != 0 {
                    r.problems.push(format!(
                        "block {disk}:{b}: in use but free in the allocation map"
                    ));
                    fixes.push(Fix::SetSubMask(disk, b, want_mask));
                } else if have_mask != want_mask {
                    r.problems.push(format!(
                        "block {disk}:{b}: subblock mask {have_mask:#x} marked used, referenced {want_mask:#x}"
                    ));
                    fixes.push(Fix::SetSubMask(disk, b, want_mask));
                }
            }
            let mut leaked_blocks = 0u64;
            for &(disk, b) in marked.keys() {
                if b >= reserved && !refs.contains_key(&(disk, b)) {
                    leaked_blocks += 1;
                    fixes.push(Fix::SetSubMask(disk, b, 0));
                }
            }
            if leaked_blocks > 0 {
                r.problems.push(format!(
                    "{leaked_blocks} blocks marked used but not referenced"
                ));
            }
            memo.after4 = Some((r.clone(), fixes.clone()));
        }
        // 5. Quota usage (§16.3 `tess quota check`): recount per owner.
        let quota = self.fsck_quota_on(memo)?;
        let [bad_users, bad_groups, bad_fsets] = self.check_quota_usage(
            quota,
            &inos,
            &geo,
            &mut r,
            &mut memo.quota,
            &mut memo.ledgers,
        )?;
        let bad_spaces = self.check_space_usage(
            &inos,
            &geo,
            &mut r,
            &mut memo.space_quota,
            &mut memo.space_ledger,
        )?;
        // 6. Repairs, each its own transaction.
        if repair {
            r.repaired += self.apply_fixes(fixes, &geo)?;
            // Recount after the repairs (freed inodes released usage).
            r.repaired += self.recount_quota(&inos, &geo, [bad_users, bad_groups, bad_fsets])?;
            if bad_spaces {
                r.repaired += self.recount_space_usage(&inos, &geo)?;
            }
            self.sync()?;
        }
        Ok(r)
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// Damage the file system for fsck tests: set `ino`'s link count to
    /// 5, free its first data block in the allocation map, and remove the
    /// root entry of `orphan` without touching its inode.
    /// The copies of the blocks of `ino` (tests).
    #[doc(hidden)]
    pub fn debug_block_copies(
        &mut self,
        ino: u64,
    ) -> Result<Vec<tess_format::addr::BlockPtr>, FsError> {
        self.ready()?;
        self.run(|c| {
            let mut v = Vec::new();
            let mut l = 0;
            while let Some(m) = c.bmap(ino, l, super::bmap::Create::No)? {
                v.push(m.ptr);
                l += 1;
            }
            Ok(v)
        })
    }

    #[doc(hidden)]
    pub fn debug_corrupt(&mut self, ino: u64, orphan: u64) -> Result<(), FsError> {
        self.ready()?;
        self.run(|c| {
            let mut d = c.inode(ino)?;
            d.nlink = 5;
            c.put_inode(ino, &d)?;
            let (first, first_nsub, _) = c
                .block_refs(ino)?
                .into_iter()
                .find(|(_, _, l)| *l == 0)
                .ok_or(FsError::Inval)?;
            c.free_subblocks(first, first_nsub)?;
            let mut pos = 0;
            loop {
                let (v, end) = c.dir_read(sysino::ROOT, pos, 64)?;
                if let Some(e) = v.iter().find(|e| e.ino == orphan) {
                    let name = e.name.clone();
                    c.dir_remove(sysino::ROOT, &name)?;
                    return Ok(());
                }
                match v.last() {
                    Some(e) if !end => pos = e.next,
                    _ => return Err(FsError::NoEnt),
                }
            }
        })
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// Byte extents of disk `index` that hold data: the descriptor area
    /// and every block the allocation map marks used, coalesced, sorted
    /// (mirror resync copies only these, §12.7).
    pub fn used_extents(&mut self, index: u32) -> Result<Vec<(u64, u64)>, FsError> {
        self.ready()?;
        let geo = self.geometry().ok_or(FsError::Stale)?.clone();
        let d = *geo.disk(index)?;
        let bs = geo.block_size() as u64;
        let mut need = Need(false);
        // A set, not a sort: slice sorts take a stack frame too large for
        // the kernel.
        let mut blocks: BTreeSet<u64> = BTreeSet::new();
        for b in 0..DESC_AREA.div_ceil(bs) {
            blocks.insert(b);
        }
        for reg in 0..geo.n_regions {
            if let Some(v) = need.take(self.run(|c| c.used_blocks(reg, index)))? {
                for b in v {
                    blocks.insert(b);
                }
            }
        }
        need.check()?;
        let mut out: Vec<(u64, u64)> = Vec::new();
        for b in blocks {
            let off = d.data_start + b * bs;
            match out.last_mut() {
                Some((o, l)) if *o + *l == off => *l += bs,
                _ => out.push((off, bs)),
            }
        }
        Ok(out)
    }
}

/// The quota files, present only with quotas on (§16.3).
const QUOTA_FILES: [u64; 3] = [
    sysino::QUOTA_USER,
    sysino::QUOTA_GROUP,
    sysino::QUOTA_FILESET,
];

/// System files whose blocks are referenced through their block maps.
fn sys_files(geo: &super::geo::Geometry) -> Vec<u64> {
    let mut v = alloc::vec![
        sysino::INODE_FILE,
        sysino::DISKTAB,
        sysino::POOLTAB,
        sysino::JNLTAB,
        sysino::FSETTAB,
        sysino::SNAPTAB,
        sysino::INO_ALLOC,
    ];
    v.extend(QUOTA_FILES);
    v.extend((0..u64::from(super::geo::SHADOW_FILES)).map(|s| sysino::SNAP_BASE + s));
    v.extend(geo.pool_ids().map(|p| sysino::ALLOC_MAP + u64::from(p)));
    v.extend((0..u64::from(geo.log_slots)).map(|s| sysino::JOURNAL_BASE + s));
    v
}

impl<L: crate::sync::LockBackend> super::Ctx<'_, L> {
    /// The record of `ino`, `None` if it is free (fsck).
    pub(crate) fn raw_inode(&mut self, ino: u64) -> Result<Option<DiskInode>, FsError> {
        let rec = self.rec(ino)?;
        Ok(tess_format::inode::read_record(rec, ino)?
            .filter(|d| !d.is_free() && d.mode & mode::S_IFMT != 0))
    }
}

/// Up to 8 ids whose recorded quota usage differs from what their inodes
/// hold. Out of line: it keeps `fsck`'s stack frame small.
#[inline(never)]
fn quota_details(
    out: &mut Vec<String>,
    kn: &str,
    have: &BTreeMap<u32, (u64, u64)>,
    want: &BTreeMap<u32, (u64, u64)>,
) {
    // Inserted one by one: `collect` into a set sorts with a large frame.
    let mut ids = BTreeSet::new();
    for id in want.keys().chain(have.keys()) {
        ids.insert(*id);
    }
    for id in ids
        .into_iter()
        .filter(|id| have.get(id) != want.get(id))
        .take(8)
    {
        let (hb, hi) = have.get(&id).copied().unwrap_or_default();
        let (wb, wi) = want.get(&id).copied().unwrap_or_default();
        out.push(format!(
            "  {kn} {id}: recorded {hb} bytes {hi} inodes, inodes hold {wb} bytes {wi} inodes"
        ));
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// Blocks only snapshots hold: their dead lists (§16.1), as reference
    /// lists of pseudo owners. Out of line: keeps `fsck_pass` small.
    #[inline(never)]
    fn add_dead_lists(
        &mut self,
        geo: &super::geo::Geometry,
        lists: &mut BTreeMap<u64, Vec<(tess_format::addr::DiskAddr, u16, u8)>>,
    ) -> Result<(), FsError> {
        for s in &geo.snaps {
            let sh = super::snap::shadow_ino(s.slot);
            let v = self.dead_blocks(s.slot)?;
            lists
                .entry(sh | 1 << 63)
                .or_default()
                .extend(v.into_iter().map(|(a, nsub)| (a, nsub, 0)));
        }
        Ok(())
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// Usage per id of quota kind `k` as its ledgers record it, summed
    /// over every slot: `Need` until every ledger block was read, each
    /// kept in `lr` once read.
    fn recorded_usage(
        &mut self,
        k: u8,
        lr: &mut LedgerRead,
    ) -> Result<BTreeMap<u32, (u64, u64)>, FsError> {
        let blocks = match &lr.blocks {
            Some(b) => b.clone(),
            None => lr.blocks.insert(self.ledger_blocks(k)?).clone(),
        };
        let mut need = Need(false);
        for lb in blocks {
            if lr.usage.contains_key(&lb) {
                continue;
            }
            if need.0 && self.reads_backlog_full() {
                break;
            }
            if let Some(v) = need.take(self.ledger_block_usage(k, lb))? {
                lr.usage.insert(lb, v);
            }
        }
        need.check()?;
        let mut m: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
        for &(id, b, i) in lr.usage.values().flatten() {
            let e = m.entry(id).or_default();
            e.0 = e.0.wrapping_add(b);
            e.1 = e.1.wrapping_add(i);
        }
        // Changes of this mount not folded into its ledger yet.
        for (id, d) in self.cache.qpending.snapshot_kind(k) {
            let e = m.entry(id).or_default();
            e.0 = e.0.wrapping_add_signed(d.bytes);
            e.1 = e.1.wrapping_add_signed(d.inodes);
        }
        m.retain(|_, u| *u != (0, 0));
        Ok(m)
    }

    /// Whether the file system keeps quotas, as first read by this check.
    fn fsck_quota_on(&mut self, memo: &mut Memo) -> Result<bool, FsError> {
        if let Some(q) = memo.quota_on {
            return Ok(q);
        }
        let q = self.run(|c| c.quota_on())?;
        memo.quota_on = Some(q);
        Ok(q)
    }

    /// Step 5 of the check: recount quota usage per user, group and
    /// fileset and compare it with the ledgers; which kinds differ. Out of
    /// line: keeps `fsck_pass` small.
    #[inline(never)]
    fn check_quota_usage(
        &mut self,
        quota: bool,
        inos: &BTreeMap<u64, Ino>,
        geo: &super::geo::Geometry,
        r: &mut Report,
        seen: &mut [Option<BTreeMap<u32, (u64, u64)>>; 3],
        ledgers: &mut [LedgerRead; 3],
    ) -> Result<[bool; 3], FsError> {
        let mut maps: [BTreeMap<u32, (u64, u64)>; 3] = Default::default();
        let sub = geo.sub_size();
        for (&ino, i) in inos {
            if ino < sysino::FIRST_USER {
                continue;
            }
            for (m, id) in maps.iter_mut().zip([i.d.uid, i.d.gid, i.d.fileset]) {
                let e = m.entry(id).or_default();
                e.0 += i.d.nsub * sub;
                e.1 += 1;
            }
        }
        let mut bad = [false; 3];
        if !quota {
            return Ok(bad);
        }
        for ((((k, want), b), seen), lr) in (0u8..)
            .zip(maps.iter())
            .zip(bad.iter_mut())
            .zip(seen)
            .zip(ledgers.iter_mut())
        {
            let have = match seen {
                Some(h) => h.clone(),
                None => seen.insert(self.recorded_usage(k, lr)?).clone(),
            };
            if have != *want {
                let n = want
                    .iter()
                    .filter(|(id, u)| have.get(id) != Some(u))
                    .count()
                    + have.keys().filter(|id| !want.contains_key(id)).count();
                let kn = match k {
                    0 => "user",
                    1 => "group",
                    _ => "fileset",
                };
                r.problems.push(format!(
                    "{kn} quota usage differs from the inodes for {n} ids"
                ));
                quota_details(&mut r.problems, kn, &have, want);
                *b = true;
            }
        }
        Ok(bad)
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// Check independent fileset space inode ledgers (`kind::SPACE`, §16.2).
    #[inline(never)]
    fn check_space_usage(
        &mut self,
        inos: &BTreeMap<u64, Ino>,
        geo: &super::geo::Geometry,
        r: &mut Report,
        seen: &mut Option<BTreeMap<u32, (u64, u64)>>,
        lr: &mut LedgerRead,
    ) -> Result<bool, FsError> {
        if !self.has_fileset_links() {
            return Ok(false);
        }
        let mut want: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
        for (&ino, i) in inos {
            if ino < sysino::FIRST_USER {
                continue;
            }
            let sp = geo.space_of_fileset(i.d.fileset);
            if sp != 0 {
                want.entry(sp).or_default().1 += 1;
            }
        }
        let have = match seen {
            Some(h) => h.clone(),
            None => seen
                .insert(self.recorded_usage(super::quota::kind::SPACE, lr)?)
                .clone(),
        };
        if have != want {
            let n = want
                .iter()
                .filter(|(id, u)| have.get(id) != Some(u))
                .count()
                + have.keys().filter(|id| !want.contains_key(id)).count();
            r.problems.push(format!(
                "inode space usage differs from the inodes for {n} spaces"
            ));
            quota_details(&mut r.problems, "space", &have, &want);
            return Ok(true);
        }
        Ok(false)
    }

    #[inline(never)]
    fn recount_space_usage(
        &mut self,
        inos: &BTreeMap<u64, Ino>,
        geo: &super::geo::Geometry,
    ) -> Result<u64, FsError> {
        let mut fresh: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
        for &ino in inos.keys() {
            if ino < sysino::FIRST_USER || self.run(|c| c.raw_inode(ino))?.is_none() {
                continue;
            }
            let d = self.run(|c| c.inode(ino))?;
            let sp = geo.space_of_fileset(d.fileset);
            if sp != 0 {
                fresh.entry(sp).or_default().1 += 1;
            }
        }
        self.rewrite_quota(super::quota::kind::SPACE, &fresh)
    }

    /// Rewrite the ledgers of the quota kinds in `bad` from a recount
    /// after the repairs; returns the ids fixed. Out of line: keeps
    /// `fsck_pass` small.
    #[inline(never)]
    fn recount_quota(
        &mut self,
        inos: &BTreeMap<u64, Ino>,
        geo: &super::geo::Geometry,
        bad: [bool; 3],
    ) -> Result<u64, FsError> {
        let mut fixed = 0;
        for (k, bad) in (0u8..).zip(bad) {
            if !bad {
                continue;
            }
            let mut fresh: BTreeMap<u32, (u64, u64)> = BTreeMap::new();
            for (&ino, i) in inos {
                if ino < sysino::FIRST_USER || self.run(|c| c.raw_inode(ino))?.is_none() {
                    continue;
                }
                let id = match k {
                    0 => i.d.uid,
                    1 => i.d.gid,
                    _ => i.d.fileset,
                };
                let d = self.run(|c| c.inode(ino))?;
                let e = fresh.entry(id).or_default();
                e.0 += d.nsub * geo.sub_size();
                e.1 += 1;
            }
            fixed += self.rewrite_quota(k, &fresh)?;
        }
        Ok(fixed)
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// Apply the repairs, each its own transaction; returns how many.
    /// Out of line: keeps `fsck_pass` small.
    #[inline(never)]
    fn apply_fixes(
        &mut self,
        fixes: Vec<Fix>,
        _geo: &super::geo::Geometry,
    ) -> Result<u64, FsError> {
        let mut n = 0;
        for f in fixes {
            match f {
                Fix::MapFree(ino) => self.run(|c| c.set_ino_state(ino, InoState::Free))?,
                Fix::Nlink(ino, d) => self.run(|c| c.put_inode(ino, &d))?,
                Fix::SetSubMask(disk, b, mask) => {
                    self.run(|c| c.set_block_submask(disk, b, mask))?;
                }
                Fix::FreeInode(ino, mut d) => {
                    d.nlink = 0;
                    self.run(|c| c.put_inode(ino, &d))?;
                    self.free_inode(ino)?;
                }
            }
            n += 1;
        }
        Ok(n)
    }

    /// Blocks of `ino` to compare across their copies (§18.5, GPFS
    /// `mmrestripefs --check-conflicting-replicas`): with `meta` its
    /// metadata blocks, else up to `max` data blocks of a regular file
    /// from logical block `from`. Only blocks with two or more copies
    /// that can be read (not stale, disk not down) are listed. Returns
    /// where the next call starts (`None`: done).
    pub fn replica_items(
        &mut self,
        ino: u64,
        meta: bool,
        from: u64,
        max: usize,
    ) -> Result<(Vec<ReplicaItem>, Option<u64>), FsError> {
        self.ready()?;
        let geo = self.geometry().ok_or(FsError::Stale)?;
        let bs = geo.block_size() as u64;
        let ipb = geo.inodes_per_block();
        let ipu = (geo.sub_size() / (geo.inode_size.max(1) as u64)).max(1);
        let units_per_blk = (ipb / ipu).max(1);
        let is_ifile_nonroot = meta && ino == sysino::INODE_FILE && from > 0;
        // On shared mounts, each non-root INODE_FILE leaf block acquires
        // `units_per_blk` (32) InodeRec tokens; cap INODE_FILE windows to 1
        // logical block so block 0's barrier XW never spans `first > 0` and
        // each non-root window stays within the kernel's per-op token-set cap.
        let eff_max = if meta && ino == sysino::INODE_FILE && self.locks.is_enabled() {
            1
        } else {
            max
        };
        let to = from.saturating_add(eff_max as u64);
        if meta {
            // What this node changed is home before its copies are read.
            let needs_sync = if ino == sysino::INODE_FILE {
                self.repair_ifile_needs_sync(from)?
            } else if ino < sysino::FIRST_USER {
                self.repair_sys_needs_sync(ino)
            } else {
                self.repair_needs_sync(ino)
            };
            if needs_sync {
                self.sync()?;
            }
        }
        let (res, took_barrier) = self.run(|c| {
            // Narrow barrier (§9.6, §12.8): user inodes take their own InodeObj
            // and InodeRec (RO); non-root INODE_FILE blocks take InodeObj{1}
            // plus the leaf block's InodeRec units (RO); only fixed system files
            // and INODE_FILE block 0 take the global barrier in XW.
            let mut took_barrier = false;
            if meta && c.locks.is_enabled() {
                if ino >= sysino::FIRST_USER {
                    c.need(
                        tess_proto::types::TokenKey::InodeObj { ino },
                        tess_proto::types::Mode::Ro,
                    )?;
                } else if is_ifile_nonroot {
                    c.need(
                        tess_proto::types::TokenKey::InodeObj {
                            ino: sysino::INODE_FILE,
                        },
                        tess_proto::types::Mode::Ro,
                    )?;
                } else {
                    c.need(super::ops::barrier_key(), tess_proto::types::Mode::Xw)?;
                    took_barrier = true;
                }
            }
            let (ptrs, nx) = c.replica_ptrs(ino, meta, from, to)?;
            if is_ifile_nonroot && c.locks.is_enabled() {
                for (logical, _) in &ptrs {
                    if *logical != u64::MAX && *logical > 0 {
                        let first_u = logical.saturating_mul(units_per_blk);
                        for u in first_u..first_u.saturating_add(units_per_blk) {
                            c.need(
                                tess_proto::types::TokenKey::InodeRec { unit: u },
                                tess_proto::types::Mode::Ro,
                            )?;
                        }
                    }
                }
            }
            // A symbolic link's block holds its target in its first bytes
            // only (written alone, no header): compared there, as data
            // (release6's scrub reported every block-stored link whose
            // block had old contents past the target).
            let lnk = meta
                && matches!(c.inode(ino), Ok(d) if d.mode & tess_format::inode::mode::S_IFMT
                    == tess_format::inode::mode::S_IFLNK);
            let mut out = Vec::new();
            for (logical, p) in &ptrs {
                // Preallocated (unwritten) or known-zero data blocks: what
                // their copies hold on disk was never written and is never
                // read (reads return zeros), so it may differ (release5's
                // scrub reported 4.3 GiB of fsstress's preallocations).
                if !meta
                    && p.flags
                        & (tess_format::addr::ptr_flags::UNWRITTEN
                            | tess_format::addr::ptr_flags::ZERO)
                        != 0
                {
                    continue;
                }
                let mut copies = Vec::new();
                for (i, a) in p.replicas() {
                    if p.is_stale(i) || c.alloc.is_down(a.disk) {
                        continue;
                    }
                    copies.push(c.loc(*a)?);
                }
                if copies.len() >= 2 {
                    let target = lnk && *logical == 0;
                    out.push(ReplicaItem {
                        ino,
                        logical: *logical,
                        meta: meta && !target,
                        copies,
                        len: if target {
                            super::names::SYMLINK_IO_ALIGN as u64
                        } else if meta {
                            bs
                        } else {
                            u64::from(p.nsub) * c.geo.sub_size()
                        },
                        data_csum: if meta { None } else { p.data_csum() },
                    });
                }
            }
            // The next window: at the next mapped block (data: below the
            // size).
            let end = match c.inode(ino) {
                Ok(_) if meta => u64::MAX,
                Ok(d) => d.size.div_ceil(c.geo.data_block_size()),
                Err(_) => 0,
            };
            Ok(((out, nx.filter(|n| *n < end)), took_barrier))
        })?;
        if took_barrier {
            self.note_barrier_xw();
        }
        Ok(res)
    }
}

/// A block whose copies are compared (`Fs::replica_items`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplicaItem {
    pub ino: u64,
    /// Logical block (data, leaves); [`u64::MAX`] for other metadata.
    pub logical: u64,
    pub meta: bool,
    /// The copies that can be read, first copy first.
    pub copies: Vec<super::Loc>,
    pub len: u64,
    /// Stored data block CRC32C when `ptr_flags::HAS_CSUM` is set (§7.6).
    pub data_csum: Option<u32>,
}

/// Arbitrate conflicting data replicas during scrub using the stored CRC32C
/// (§7.6, §12.8): returns the index of the first readable copy whose CRC32C
/// matches `expected_csum`, or `None` when no checksum is recorded or no copy
/// matches.
pub fn scrub_pick_data_replica(copies: &[&[u8]], expected_csum: Option<u32>) -> Option<usize> {
    let want = expected_csum?;
    copies
        .iter()
        .position(|b| tess_format::crc::crc32c(b) == want)
}

/// Check fileset table invariants and collect valid unlinked fileset root
/// directory inodes (which act as detached subtree roots in `count_links`).
#[inline(never)]
fn check_filesets(
    fsets: &[tess_format::systab::FilesetEntry],
    inos: &BTreeMap<u64, Ino>,
    r: &mut Report,
) -> BTreeSet<u64> {
    use tess_format::inode::iflags;
    use tess_format::systab::fset_flags;
    let mut unlinked = BTreeSet::new();
    for e in fsets {
        if e.id == 0 {
            continue;
        }
        let raw_name = super::fileset::name_of(e);
        let fname = String::from_utf8_lossy(&raw_name);
        let is_unlinked = e.flags & fset_flags::UNLINKED != 0;
        if e.flags & fset_flags::DELETING != 0 {
            r.problems
                .push(format!("fileset {fname:?} ({}): unfinished deletion", e.id));
            if is_unlinked && inos.get(&e.root_ino).is_some_and(|i| i.d.is_dir()) {
                unlinked.insert(e.root_ino);
            }
            continue;
        }
        match inos.get(&e.root_ino) {
            None => r.problems.push(format!(
                "fileset {fname:?} ({}): root inode {} is free",
                e.id, e.root_ino
            )),
            Some(i) => {
                if !i.d.is_dir() {
                    r.problems.push(format!(
                        "fileset {fname:?} ({}): root inode {} is not a directory",
                        e.id, e.root_ino
                    ));
                } else {
                    if i.d.fileset != e.id {
                        r.problems.push(format!(
                            "fileset {fname:?} ({}): root inode {} records fileset {}",
                            e.id, e.root_ino, i.d.fileset
                        ));
                    }
                    if i.d.flags & iflags::FSET_ROOT == 0 {
                        r.problems.push(format!(
                            "fileset {fname:?} ({}): root inode {} lacks FSET_ROOT",
                            e.id, e.root_ino
                        ));
                    }
                    if is_unlinked {
                        unlinked.insert(e.root_ino);
                        if i.d.parent_hint != e.root_ino {
                            r.problems.push(format!(
                                "unlinked fileset {fname:?} ({}): root {} parent_hint is {}",
                                e.id, e.root_ino, i.d.parent_hint
                            ));
                        }
                    } else if e.junction_dir != 0 && i.d.parent_hint != e.junction_dir {
                        r.problems.push(format!(
                            "fileset {fname:?} ({}): junction_dir {} != root parent_hint {}",
                            e.id, e.junction_dir, i.d.parent_hint
                        ));
                    }
                }
            }
        }
    }
    unlinked
}

/// Step 2 of fsck: count the links each entry gives (out of line: the
/// kernel's stack frame limit).
#[inline(never)]
fn count_links(
    dirs: &[u64],
    entries: &[(u64, super::DirEntryOut)],
    unlinked_roots: &BTreeSet<u64>,
    inos: &mut BTreeMap<u64, Ino>,
    r: &mut Report,
) {
    for &dir in dirs {
        if let Some(i) = inos.get_mut(&dir) {
            // `.`, plus the entry in its parent counted below.
            i.links += 1;
        }
    }
    for (dir, e) in entries {
        let name = String::from_utf8_lossy(&e.name);
        let mut subdir = false;
        match inos.get_mut(&e.ino) {
            None => r.problems.push(format!(
                "directory {dir}: entry {name:?} names free inode {}",
                e.ino
            )),
            Some(t) => {
                t.links += 1;
                if e.ftype != ftype_of(t.d.mode) {
                    r.problems.push(format!(
                        "directory {dir}: entry {name:?} has type {} but inode {} is {}",
                        e.ftype,
                        e.ino,
                        ftype_of(t.d.mode)
                    ));
                }
                if t.d.is_dir() {
                    subdir = true;
                    if t.d.parent_hint != *dir {
                        r.problems.push(format!(
                            "directory {}: parent is {dir}, recorded {}",
                            e.ino, t.d.parent_hint
                        ));
                    }
                }
            }
        }
        if subdir && let Some(p) = inos.get_mut(dir) {
            // Its `..` links back here.
            p.links += 1;
        }
    }
    if let Some(root) = inos.get_mut(&sysino::ROOT) {
        // The root is its own parent: `..` once more.
        root.links += 1;
    }
    for &uroot in unlinked_roots {
        if let Some(u) = inos.get_mut(&uroot) {
            // An unlinked fileset root is its own parent: `..` once more.
            u.links += 1;
        }
    }
}

//! Snapshots (§16.1): read-only, copy-on-write images of the whole file
//! system (global snapshots) or of one independent fileset's inode space
//! (fileset snapshots, §16.2).
//!
//! - Every block pointer carries the *birth* epoch of its block: the id of
//!   the newest snapshot taken before it was allocated. An inode's *copy
//!   target* is the newest valid snapshot covering its space: the newest
//!   global one or the newest of its space, whichever is newer
//!   (`Geometry::cow_of_space`). A user inode's block born before its copy
//!   target is shared with it: it is never changed in place (a write goes
//!   to a new block, after copying the old content) and never freed while
//!   the snapshot exists (it goes to the target's *dead list*, with its
//!   space).
//! - Before the first change of a user inode's record after its copy
//!   target, the record is copied into the target's shadow records (at the
//!   inode file's positions). A slot that was free is recorded as a free
//!   marker.
//! - Snapshot slot `s` lives in shadow inode file `SNAP_BASE + s % 16` from
//!   logical block `(s / 16) << 33`: its records, then its dead list from
//!   `DEAD_LB` on. A slot below 16 counts its dead list in its file's size
//!   (as before there were more slots), the others in their dead list's
//!   first entry.
//! - Reading snapshot `s` resolves inode `i` through the shadow records of
//!   `s` and every newer snapshot, then the live record (ditto
//!   resolution); the trees it points to are immutable. A fileset snapshot
//!   shows its space only: a directory of another space is empty, any other
//!   inode of another space stale.
//! - Deleting snapshot `x`: each record of `x` moves to the nearest older
//!   snapshot covering the record's space (a free marker: the nearest older
//!   snapshot) unless that one has one; each dead list entry born before
//!   the nearest older snapshot covering its space moves to that one's dead
//!   list, the others are freed; then `x`'s blocks are freed. Each step is
//!   one transaction, so a deletion resumes after a crash.
//!
//! Creating and deleting snapshots needs the barrier token in `Xw`: every
//! other node has committed, checkpointed and dropped its cache, and
//! re-reads the snapshot and fileset tables before its next operation.
//!
//! A shadow file is covered by `InodeObj{shadow ino}` (the snapshots of one
//! file share it); the snapshot table (inode 11) changes only under the
//! barrier.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use tess_format::addr::{BlockPtr, DiskAddr};
use tess_format::block::BlockType;
use tess_format::inode::{self, DiskInode, Ts, mode};
use tess_format::systab::{
    FilesetEntry, SnapshotEntry, decode_table, encode_table, fset_flags, snap_state,
};
use tess_proto::types::{Mode, TokenKey};

use super::bmap::Create;
use super::cache::Loc;
use super::geo::{
    LEGACY_SNAP_ID, LEGACY_SNAPS, MAX_SNAP_ID, MAX_SNAPS, SHADOW_FILES, Snap, sysino,
};
use super::ops::{Fs, barrier_key};
use super::{Ctx, FsError};

/// First logical block of a slot's dead list, from the slot's first block
/// (§16.1); its records occupy the blocks below it.
const DEAD_LB: u64 = 1 << 32;
/// Logical blocks of one slot in its shadow file: records, then the dead
/// list.
const SLOT_SPAN: u64 = 1 << 33;
/// Bytes per dead list entry: disk (u32), space (u32), sub (u64), birth
/// (u64).
const DEAD_ENT: usize = 24;
/// Dead list entries handled per deletion step.
const DEAD_BATCH: u64 = 256;

/// Snapshot names are 1 to 64 bytes.
pub const MAX_SNAP_NAME: usize = 64;

/// The inode a free marker record is recognized by (`snap_link`).
const FREE_MARK: u64 = u64::MAX;

/// A snapshot as reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapInfo {
    pub id: u64,
    pub slot: u16,
    /// 0: global; else the independent fileset it covers.
    pub space: u32,
    pub name: Vec<u8>,
    pub created_ns: u64,
    pub deleting: bool,
    /// Blocks only it holds.
    pub dead_blocks: u64,
}

/// The shadow inode file holding snapshot slot `slot`.
pub fn shadow_ino(slot: u16) -> u64 {
    sysino::SNAP_BASE + u64::from(slot % SHADOW_FILES)
}

/// First logical block of slot `slot` in its shadow file.
fn slot_base(slot: u16) -> u64 {
    u64::from(slot / SHADOW_FILES) * SLOT_SPAN
}

fn shadow_key(slot: u16) -> TokenKey {
    TokenKey::InodeObj {
        ino: shadow_ino(slot),
    }
}

/// Index of dead list entry `i` of slot `slot`: past the count entry of a
/// slot from 16 on.
fn entry_index(slot: u16, i: u64) -> u64 {
    if slot < SHADOW_FILES { i } else { i + 1 }
}

/// Whether snapshot `s` covers inode space `space`.
fn covers(s: &Snap, space: u32) -> bool {
    s.space == 0 || s.space == space
}

/// The nearest snapshot older than `v[i]` covering inode space `space`.
fn older_covering(v: &[Snap], i: usize, space: u32) -> Option<Snap> {
    v.get(..i)?.iter().rev().find(|s| covers(s, space)).cloned()
}

fn name_of(n: &[u8; 64]) -> Vec<u8> {
    n.iter().copied().take_while(|b| *b != 0).collect()
}

fn now_ns(t: Ts) -> u64 {
    (t.sec.max(0) as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(t.nsec))
}

/// Whether snapshots cover inode `ino`: user inodes and the root
/// directory (system files are not part of a snapshot).
pub(crate) fn snapped(ino: u64) -> bool {
    ino >= sysino::FIRST_USER || ino == sysino::ROOT
}

/// The inode in record `rec`: `None` for a free slot or a free marker.
fn rec_inode(rec: &[u8], ino: u64) -> Result<Option<DiskInode>, FsError> {
    Ok(inode::read_record(rec, ino)?.filter(|d| d.snap_link != FREE_MARK))
}

/// The inode space of every fileset outside space 0 (§16.2): an
/// independent fileset is its own, an explicit-space dependent one keeps
/// its recorded `inode_space`, and a legacy dependent one follows its
/// `parent` chain.
pub(crate) fn fileset_spaces(v: &[FilesetEntry]) -> Vec<(u32, u32)> {
    // Inserted one by one: collecting into a map sorts with a 4 KiB
    // buffer on the stack (kernel frames).
    let mut by_id: BTreeMap<u32, (u32, u32, u32)> = BTreeMap::new();
    for e in v {
        by_id.insert(e.id, (e.flags, e.parent, e.inode_space));
    }
    let max_hops = by_id.len().saturating_add(1);
    let mut out: Vec<(u32, u32)> = Vec::new();
    for (&id, &(flags, parent, explicit)) in &by_id {
        let space = if id == 0 {
            0
        } else if flags & fset_flags::INDEPENDENT != 0 {
            id
        } else if flags & fset_flags::EXPLICIT_SPACE != 0 {
            explicit
        } else {
            let mut cur = parent;
            let mut resolved = 0;
            for _ in 0..max_hops {
                if cur == 0 {
                    break;
                }
                let Some(&(pf, pp, pexp)) = by_id.get(&cur) else {
                    break;
                };
                if pf & fset_flags::INDEPENDENT != 0 {
                    resolved = cur;
                    break;
                }
                if pf & fset_flags::EXPLICIT_SPACE != 0 {
                    resolved = pexp;
                    break;
                }
                cur = pp;
            }
            resolved
        };
        if space != 0 {
            out.push((id, space));
        }
    }
    out
}

/// Sorted ids of unlinked filesets (`fset_flags::UNLINKED`, §16.2).
pub(crate) fn unlinked_filesets(v: &[FilesetEntry]) -> Vec<u32> {
    let mut s = alloc::collections::BTreeSet::new();
    for e in v {
        if e.id != 0 && e.flags & fset_flags::UNLINKED != 0 {
            s.insert(e.id);
        }
    }
    s.into_iter().collect()
}

/// The copy targets (§16.1): the newest valid global snapshot, and per
/// space with valid fileset snapshots the newer of its newest and that.
fn cow_targets(v: &[Snap]) -> (u64, Vec<(u32, u64)>) {
    let valid = || v.iter().filter(|s| s.state == snap_state::VALID);
    let global = valid()
        .filter(|s| s.space == 0)
        .map(|s| s.id)
        .max()
        .unwrap_or(0);
    let mut spaces: BTreeMap<u32, u64> = BTreeMap::new();
    for s in valid().filter(|s| s.space != 0) {
        let e = spaces.entry(s.space).or_insert(0);
        *e = (*e).max(s.id);
    }
    (
        global,
        spaces
            .into_iter()
            .map(|(s, id)| (s, id.max(global)))
            .collect(),
    )
}

impl<L: crate::sync::LockBackend> Ctx<'_, L> {
    /// The inode space of `ino` (§16.2): from its record as this operation
    /// found it (a freed inode's too), else as it is now (an inode this
    /// operation allocates); 0 without spaces.
    pub(crate) fn space_of(&mut self, ino: u64) -> Result<u32, FsError> {
        if !self.geo.fileset_spaces() {
            return Ok(0);
        }
        if let Some((_, rec)) = self.snap_recs.iter().find(|(i, _)| *i == ino)
            && let Some(d) = rec_inode(rec, ino)?
        {
            return Ok(self.geo.space_of_fileset(d.fileset));
        }
        match self.inode(ino) {
            Ok(d) => Ok(self.geo.space_of_fileset(d.fileset)),
            Err(FsError::Stale) => Ok(0),
            Err(e) => Err(e),
        }
    }

    /// The copy target of `ino` (§16.1): 0 if no snapshot covers it.
    pub(crate) fn cow_of(&mut self, ino: u64) -> Result<u64, FsError> {
        if !self.geo.cow_spaces() {
            return Ok(self.geo.snap_cow);
        }
        let s = self.space_of(ino)?;
        Ok(self.geo.cow_of_space(s))
    }

    /// Whether block pointer `p` of inode `ino` is shared with a snapshot.
    pub(crate) fn shared(&mut self, ino: u64, p: &BlockPtr) -> Result<bool, FsError> {
        if !snapped(ino) || p.is_hole() || !self.geo.snap_any() {
            return Ok(false);
        }
        Ok(p.birth_epoch() < self.cow_of(ino)?)
    }

    /// Give up `nsub` subblocks at `a` (born `birth`) of inode `ino`: freed,
    /// unless a snapshot shares them (then its copy target keeps them on its
    /// dead list with their exact `nsub` count).
    pub(crate) fn release_sub(
        &mut self,
        ino: u64,
        a: DiskAddr,
        nsub: u16,
        birth: u64,
    ) -> Result<(), FsError> {
        let birth = birth & tess_format::addr::BIRTH_EPOCH_MASK;
        if snapped(ino) && self.geo.snap_any() {
            let t = self.cow_of(ino)?;
            if birth < t {
                let space = self.space_of(ino)?;
                // Appended at the end of the operation (snap_flush).
                self.snap_dead.push((a, nsub, birth, t, space));
                return Ok(());
            }
        }
        self.free_subblocks(a, nsub)
    }

    /// [`Ctx::release_sub`] of every copy of block/fragment `p`.
    pub(crate) fn release_ptr(&mut self, ino: u64, p: &BlockPtr) -> Result<(), FsError> {
        let epoch = p.birth_epoch();
        for (_, a) in p.replicas() {
            self.release_sub(ino, *a, p.nsub, epoch)?;
        }
        Ok(())
    }

    /// The deferred snapshot work of this operation: record copies and
    /// dead list appends (§16.1).
    pub(crate) fn snap_flush(&mut self) -> Result<(), FsError> {
        if self.snap_recs.is_empty() && self.snap_dead.is_empty() {
            return Ok(());
        }
        let recs = core::mem::take(&mut self.snap_recs);
        for (ino, rec) in &recs {
            // The record's space; of an inode this operation allocated,
            // the space it has now.
            let space = if !self.geo.fileset_spaces() {
                0
            } else if let Some(d) = rec_inode(rec, *ino)? {
                self.geo.space_of_fileset(d.fileset)
            } else {
                let now = self.live_rec(*ino)?.to_vec();
                rec_inode(&now, *ino)?.map_or(0, |d| self.geo.space_of_fileset(d.fileset))
            };
            let target = self.geo.cow_of_space(space);
            if target == 0 {
                continue;
            }
            let slot = self.snap_slot(target)?;
            if self.shadow_has(slot, *ino)? {
                continue;
            }
            // A snapshot being deleted that is newer than this one may
            // hold what this one sees.
            let newer: Vec<u16> = self
                .geo
                .snaps
                .iter()
                .filter(|s| s.id > target)
                .map(|s| s.slot)
                .collect();
            let mut src: Option<Vec<u8>> = None;
            for s in newer {
                if let Some(r) = self.shadow_get(s, *ino)? {
                    src = Some(r.to_vec());
                    break;
                }
            }
            self.shadow_put(slot, *ino, src.as_deref().unwrap_or(rec))?;
        }
        self.snap_recs = recs;
        let dead = core::mem::take(&mut self.snap_dead);
        for (a, nsub, birth, target, space) in &dead {
            let slot = self.snap_slot(*target)?;
            self.dead_append(slot, *a, *nsub, *birth, *space)?;
        }
        self.snap_dead = dead;
        Ok(())
    }

    fn snap_slot(&self, id: u64) -> Result<u16, FsError> {
        self.geo
            .snaps
            .iter()
            .find(|s| s.id == id)
            .map(|s| s.slot)
            .ok_or(FsError::Corrupt)
    }

    /// Location of the record of `ino` in slot `slot` (unit and offset),
    /// allocating its block with `create`. `None`: not mapped.
    fn shadow_loc(
        &mut self,
        slot: u16,
        ino: u64,
        create: bool,
    ) -> Result<Option<(Loc, usize)>, FsError> {
        let sh = shadow_ino(slot);
        let ipb = self.geo.inodes_per_block();
        if ino / ipb >= DEAD_LB {
            return Err(FsError::Corrupt);
        }
        let lb = slot_base(slot) + ino / ipb;
        let m = match self.bmap(sh, lb, if create { Create::Meta } else { Create::No })? {
            Some(m) => m,
            None => return Ok(None),
        };
        let sub = self.geo.sub_size();
        if m.new {
            // A fresh shadow block: every unit starts zeroed (absent).
            for u in 0..self.geo.block_size() as u64 / sub {
                let loc = self.sub_unit(&m.ptr, u * sub)?;
                self.lock(Some(shadow_key(slot)), Mode::Xw, loc)?;
                self.tx.create(loc, sub as usize, BlockType::Inode as u16);
            }
        }
        let byte = (ino % ipb) * self.geo.inode_size as u64;
        Ok(Some((
            self.sub_unit(&m.ptr, byte / sub * sub)?,
            (byte % sub) as usize,
        )))
    }

    /// The record of `ino` in slot `slot`, if one was copied.
    pub(crate) fn shadow_get(&mut self, slot: u16, ino: u64) -> Result<Option<&[u8]>, FsError> {
        let Some((loc, off)) = self.shadow_loc(slot, ino, false)? else {
            return Ok(None);
        };
        self.lock(Some(shadow_key(slot)), Mode::Ro, loc)?;
        let (isz, sub) = (self.geo.inode_size, self.geo.sub_size() as usize);
        let r = self
            .read(loc, sub)?
            .get(off..off + isz)
            .ok_or(FsError::Corrupt)?;
        Ok((!inode::record_is_empty(r)).then_some(r))
    }

    fn shadow_has(&mut self, slot: u16, ino: u64) -> Result<bool, FsError> {
        Ok(self.shadow_get(slot, ino)?.is_some())
    }

    /// Every snapshot `(slot, DiskInode)` holding a non-free shadow record for
    /// `ino` (oldest first, §18.3).
    pub(crate) fn shadow_slots_for(&mut self, ino: u64) -> Result<Vec<(u16, DiskInode)>, FsError> {
        if !snapped(ino) || self.geo.snaps.is_empty() {
            return Ok(Vec::new());
        }
        let slots: Vec<u16> = self.geo.snaps.iter().map(|s| s.slot).collect();
        let mut out = Vec::new();
        for slot in slots {
            if let Some(rec) = self.shadow_get(slot, ino)?
                && let Some(d) = rec_inode(rec, ino)?
                && !d.is_free()
                && d.mode & mode::S_IFMT != 0
            {
                out.push((slot, d));
            }
        }
        Ok(out)
    }

    /// Read tail pointer `i` from `ino`'s shadow record in `slot` (§18.3).
    pub(crate) fn shadow_tail_ptr(
        &mut self,
        slot: u16,
        ino: u64,
        xattr_len: u16,
        i: usize,
    ) -> Result<BlockPtr, FsError> {
        let rec = self.shadow_get(slot, ino)?.ok_or(FsError::Corrupt)?;
        Ok(inode::tail_ptr(rec, xattr_len, i)?)
    }

    /// Update the fixed header of `ino`'s shadow record in `slot` in place (§18.3).
    pub(crate) fn shadow_put_inode(
        &mut self,
        slot: u16,
        ino: u64,
        d: &DiskInode,
    ) -> Result<(), FsError> {
        let (loc, off) = self.shadow_loc(slot, ino, false)?.ok_or(FsError::Corrupt)?;
        self.lock(Some(shadow_key(slot)), Mode::Xw, loc)?;
        let (isz, sub) = (self.geo.inode_size, self.geo.sub_size() as usize);
        let u = self.write(loc, sub, BlockType::Inode)?;
        let dst = u.get_mut(off..off + isz).ok_or(FsError::Corrupt)?;
        inode::write_record(dst, ino, d)?;
        Ok(())
    }

    /// Update tail pointer `i` of `ino`'s shadow record in `slot` in place (§18.3).
    pub(crate) fn shadow_set_tail_ptr(
        &mut self,
        slot: u16,
        ino: u64,
        xattr_len: u16,
        i: usize,
        p: &BlockPtr,
    ) -> Result<(), FsError> {
        let (loc, off) = self.shadow_loc(slot, ino, false)?.ok_or(FsError::Corrupt)?;
        self.lock(Some(shadow_key(slot)), Mode::Xw, loc)?;
        let (isz, sub) = (self.geo.inode_size, self.geo.sub_size() as usize);
        let u = self.write(loc, sub, BlockType::Inode)?;
        let dst = u.get_mut(off..off + isz).ok_or(FsError::Corrupt)?;
        inode::set_tail_ptr(dst, xattr_len, i, p)?;
        inode::reseal_record(dst)?;
        Ok(())
    }

    fn shadow_put(&mut self, slot: u16, ino: u64, rec: &[u8]) -> Result<(), FsError> {
        let (loc, off) = self.shadow_loc(slot, ino, true)?.ok_or(FsError::Corrupt)?;
        self.lock(Some(shadow_key(slot)), Mode::Xw, loc)?;
        let (isz, sub) = (self.geo.inode_size, self.geo.sub_size() as usize);
        let u = self.write(loc, sub, BlockType::Inode)?;
        let dst = u.get_mut(off..off + isz).ok_or(FsError::Corrupt)?;
        if inode::record_is_empty(rec) {
            // The slot was free: say so, an all-zero record means absent.
            let mark = DiskInode {
                snap_link: FREE_MARK,
                ..DiskInode::default()
            };
            dst.fill(0);
            inode::write_record(dst, ino, &mark)?;
        } else {
            dst.copy_from_slice(rec);
        }
        Ok(())
    }

    /// The slot of the record `ino` has in the view of snapshot `id`: the
    /// first copy in the shadow records of it and the newer snapshots,
    /// `None` for the live record.
    fn view_rec_slot(&mut self, id: u64, ino: u64) -> Result<Option<u16>, FsError> {
        let chain: Vec<u16> = self
            .geo
            .snaps
            .iter()
            .filter(|s| s.id >= id)
            .map(|s| s.slot)
            .collect();
        for slot in chain {
            if self.shadow_has(slot, ino)? {
                return Ok(Some(slot));
            }
        }
        Ok(None)
    }

    /// The snapshot of slot `view`: its id and space.
    fn view_snap(&self, view: u16) -> Result<(u64, u32), FsError> {
        self.geo
            .snaps
            .iter()
            .find(|s| s.slot == view)
            .map(|s| (s.id, s.space))
            .ok_or(FsError::Stale)
    }

    /// Record of `ino` as snapshot slot `view` sees it. A fileset
    /// snapshot shows its space only (§16.1): an inode of another space
    /// is stale, but a directory (an independent fileset made inside),
    /// which shows empty ([`Ctx::view_hides`]).
    pub(crate) fn view_rec(&mut self, view: u16, ino: u64) -> Result<&[u8], FsError> {
        let (id, space) = self.view_snap(view)?;
        let slot = self.view_rec_slot(id, ino)?;
        if space != 0 {
            let rec = match slot {
                Some(s) => self.shadow_get(s, ino)?.ok_or(FsError::Corrupt)?.to_vec(),
                None => self.live_rec(ino)?.to_vec(),
            };
            if let Some(d) = rec_inode(&rec, ino)?
                && self.geo.space_of_fileset(d.fileset) != space
                && d.mode & mode::S_IFMT != mode::S_IFDIR
            {
                return Err(FsError::Stale);
            }
        }
        match slot {
            Some(s) => self.shadow_get(s, ino)?.ok_or(FsError::Corrupt),
            None => self.live_rec(ino),
        }
    }

    /// Whether directory `dir` shows empty in the snapshot being viewed:
    /// it belongs to another space than the fileset snapshot's (§16.1).
    pub(crate) fn view_hides(&mut self, dir: u64) -> Result<bool, FsError> {
        let Some(v) = self.view else {
            return Ok(false);
        };
        let (_, space) = self.view_snap(v)?;
        if space == 0 {
            return Ok(false);
        }
        let d = self.inode(dir)?;
        Ok(self.geo.space_of_fileset(d.fileset) != space)
    }

    /// Before the first change of user inode `ino` after its copy target:
    /// keep its record as it is now, copied into that snapshot's shadow
    /// records at the end of the operation (§16.1).
    pub(crate) fn cow_record(&mut self, ino: u64) -> Result<(), FsError> {
        if self.snap_recs.iter().any(|(i, _)| *i == ino) {
            return Ok(());
        }
        let rec = self.live_rec(ino)?.to_vec();
        self.snap_recs.push((ino, rec));
        Ok(())
    }

    fn dead_unit(
        &mut self,
        slot: u16,
        i: u64,
        create: bool,
    ) -> Result<Option<(Loc, usize)>, FsError> {
        let bs = self.geo.block_size() as u64;
        let per = bs / DEAD_ENT as u64;
        let sh = shadow_ino(slot);
        let lb = slot_base(slot) + DEAD_LB + i / per;
        let m = match self.bmap(sh, lb, if create { Create::Meta } else { Create::No })? {
            Some(m) => m,
            None => return Ok(None),
        };
        let sub = self.geo.sub_size();
        if m.new {
            for u in 0..bs / sub {
                let loc = self.sub_unit(&m.ptr, u * sub)?;
                self.lock(Some(shadow_key(slot)), Mode::Xw, loc)?;
                self.tx.create(loc, sub as usize, BlockType::Inode as u16);
            }
        }
        let byte = (i % per) * DEAD_ENT as u64;
        Ok(Some((
            self.sub_unit(&m.ptr, byte / sub * sub)?,
            (byte % sub) as usize,
        )))
    }

    /// Read (`put` `None`) or write entry `i` of slot `slot`'s dead list
    /// area. The unit size is not a multiple of the entry size (2 KiB /
    /// 24), so an entry may straddle two units: read and written in two
    /// parts then.
    fn dead_rw(
        &mut self,
        slot: u16,
        i: u64,
        put: Option<[u8; DEAD_ENT]>,
    ) -> Result<[u8; DEAD_ENT], FsError> {
        let mut out = [0u8; DEAD_ENT];
        let sub = self.geo.sub_size() as usize;
        let (loc, off) = self
            .dead_unit(slot, i, put.is_some())?
            .ok_or(FsError::Corrupt)?;
        let first = (sub - off).min(DEAD_ENT);
        let mut parts = alloc::vec![(loc, off, 0usize, first)];
        if first < DEAD_ENT {
            let next = Loc::new(loc.disk, loc.off + sub as u64);
            let alt = self.cache.alts_of(loc).shifted(sub as u64);
            self.cache.set_alts(next, alt);
            parts.push((next, 0, first, DEAD_ENT));
        }
        for (l, o, from, to) in parts {
            let n = to - from;
            match put {
                Some(v) => {
                    self.lock(Some(shadow_key(slot)), Mode::Xw, l)?;
                    let u = self.write(l, sub, BlockType::Inode)?;
                    u.get_mut(o..o + n)
                        .ok_or(FsError::Corrupt)?
                        .copy_from_slice(v.get(from..to).ok_or(FsError::Corrupt)?);
                }
                None => {
                    self.lock(Some(shadow_key(slot)), Mode::Ro, l)?;
                    let u = self.read(l, sub)?;
                    out.get_mut(from..to)
                        .ok_or(FsError::Corrupt)?
                        .copy_from_slice(u.get(o..o + n).ok_or(FsError::Corrupt)?);
                }
            }
        }
        Ok(out)
    }

    /// Entries on slot `slot`'s dead list.
    fn dead_len(&mut self, slot: u16) -> Result<u64, FsError> {
        if slot < SHADOW_FILES {
            return Ok(self.inode(shadow_ino(slot))?.size);
        }
        if self.dead_unit(slot, 0, false)?.is_none() {
            return Ok(0);
        }
        let e = self.dead_rw(slot, 0, None)?;
        let n = e
            .get(0..8)
            .and_then(|x| x.try_into().ok())
            .map(u64::from_le_bytes);
        n.ok_or(FsError::Corrupt)
    }

    fn set_dead_len(&mut self, slot: u16, n: u64) -> Result<(), FsError> {
        if slot < SHADOW_FILES {
            let sh = shadow_ino(slot);
            let mut d = self.inode(sh)?;
            d.size = n;
            return self.put_inode(sh, &d);
        }
        let mut e = [0u8; DEAD_ENT];
        e[0..8].copy_from_slice(&n.to_le_bytes());
        self.dead_rw(slot, 0, Some(e))?;
        Ok(())
    }

    /// Append `nsub` subblocks at `a` (born `birth`, of inode space `space`)
    /// to the dead list of slot `slot`. `space_word` packs `(tag << 20) | space`
    /// where `tag = 0` encodes a full block (`subs_per_block()`, 100% compatible
    /// with pre-level-12 entries) and `1..4095` encodes `nsub` of a fragment.
    fn dead_append(
        &mut self,
        slot: u16,
        a: DiskAddr,
        nsub: u16,
        birth: u64,
        space: u32,
    ) -> Result<(), FsError> {
        let n = self.dead_len(slot)?;
        let s = self.geo.subs_per_block();
        let tag = if u32::from(nsub) >= s {
            0u32
        } else {
            u32::from(nsub)
        };
        let space_word = (tag << 20) | (space & 0x000F_FFFF);
        let mut e = [0u8; DEAD_ENT];
        e[0..4].copy_from_slice(&a.disk.to_le_bytes());
        e[4..8].copy_from_slice(&space_word.to_le_bytes());
        e[8..16].copy_from_slice(&a.sub.to_le_bytes());
        e[16..24].copy_from_slice(&birth.to_le_bytes());
        self.dead_rw(slot, entry_index(slot, n), Some(e))?;
        // Mapping the entry may have changed the shadow inode (levels,
        // nsub): the count is written after it.
        self.set_dead_len(slot, n + 1)
    }

    /// Overwrite dead list entry `i` of slot `slot` in place (§18.3).
    fn dead_set(
        &mut self,
        slot: u16,
        i: u64,
        a: DiskAddr,
        nsub: u16,
        birth: u64,
        space: u32,
    ) -> Result<(), FsError> {
        let s = self.geo.subs_per_block();
        let tag = if u32::from(nsub) >= s {
            0u32
        } else {
            u32::from(nsub)
        };
        let space_word = (tag << 20) | (space & 0x000F_FFFF);
        let mut e = [0u8; DEAD_ENT];
        e[0..4].copy_from_slice(&a.disk.to_le_bytes());
        e[4..8].copy_from_slice(&space_word.to_le_bytes());
        e[8..16].copy_from_slice(&a.sub.to_le_bytes());
        e[16..24].copy_from_slice(&birth.to_le_bytes());
        self.dead_rw(slot, entry_index(slot, i), Some(e))?;
        Ok(())
    }
}

/// Cached inverted index of snapshot dead-list entries residing on a disk being
/// evacuated (`MoveSel::OffDisk`, §18.3), keeping multi-step dead-list patching
/// linear in dead-list size plus relocated blocks instead of quadratic.
pub struct DeadIndex {
    pub disk: u32,
    /// Per snapshot slot: `(snap_id, indexed_len)`.
    pub slots: BTreeMap<u16, (u64, u64)>,
    /// `addr (with addr.disk == disk) -> set of (slot, entry_idx)`.
    pub by_addr: BTreeMap<DiskAddr, BTreeSet<(u16, u64)>>,
    /// Set once an in-flight transaction mutates `by_addr`/`slots`; if that
    /// transaction later aborts, the caller drops the index cleanly.
    pub dirty: bool,
    /// Total dead-list entries scanned to build/refresh this index (tests).
    pub scanned: u64,
}

impl DeadIndex {
    pub fn new(disk: u32) -> Self {
        Self {
            disk,
            slots: BTreeMap::new(),
            by_addr: BTreeMap::new(),
            dirty: false,
            scanned: 0,
        }
    }

    fn clear_slot(&mut self, slot: u16) {
        self.slots.remove(&slot);
        let mut empty_keys = Vec::new();
        for (&addr, set) in &mut self.by_addr {
            let remove: Vec<(u16, u64)> = set.iter().copied().filter(|&(s, _)| s == slot).collect();
            for item in remove {
                set.remove(&item);
            }
            if set.is_empty() {
                empty_keys.push(addr);
            }
        }
        for k in empty_keys {
            self.by_addr.remove(&k);
        }
    }
}

impl<L: crate::sync::LockBackend> Ctx<'_, L> {
    #[inline(never)]
    fn sync_dead_index(&mut self, idx: &mut DeadIndex) -> Result<(), FsError> {
        let snaps: Vec<(u16, u64)> = self.geo.snaps.iter().map(|s| (s.slot, s.id)).collect();
        let mut active = BTreeSet::new();
        for &(s, _) in &snaps {
            active.insert(s);
        }
        let mut drop_slots: Vec<u16> = idx
            .slots
            .keys()
            .copied()
            .filter(|s| !active.contains(s))
            .collect();
        for &(slot, snap_id) in &snaps {
            let cur_len = self.dead_len(slot)?;
            if let Some(&(old_id, old_len)) = idx.slots.get(&slot)
                && (old_id != snap_id || cur_len < old_len)
            {
                drop_slots.push(slot);
            }
        }
        for slot in drop_slots {
            idx.clear_slot(slot);
        }
        for (slot, snap_id) in snaps {
            let cur_len = self.dead_len(slot)?;
            let start = idx.slots.get(&slot).map_or(0, |&(_, l)| l);
            if start == 0 {
                idx.slots.insert(slot, (snap_id, 0));
            }
            for j in start..cur_len {
                let (a, _, _, _) = self.dead_get(slot, j)?;
                idx.scanned += 1;
                if a.disk == idx.disk {
                    idx.by_addr.entry(a).or_default().insert((slot, j));
                }
                idx.slots.insert(slot, (snap_id, j + 1));
            }
        }
        Ok(())
    }

    #[inline(never)]
    fn dead_patch_map_linear(
        &mut self,
        remap: &BTreeMap<DiskAddr, Option<DiskAddr>>,
    ) -> Result<u64, FsError> {
        let slots: Vec<u16> = self.geo.snaps.iter().map(|s| s.slot).collect();
        let mut patched = 0u64;
        for slot in slots {
            let mut len = self.dead_len(slot)?;
            let mut j = 0u64;
            while j < len {
                let (a, nsub, birth, space) = self.dead_get(slot, j)?;
                match remap.get(&a) {
                    Some(Some(new_a)) => {
                        self.dead_set(slot, j, *new_a, nsub, birth, space)?;
                        patched += 1;
                        j += 1;
                    }
                    Some(None) => {
                        len -= 1;
                        if j < len {
                            let (la, lnsub, lbirth, lspace) = self.dead_get(slot, len)?;
                            self.dead_set(slot, j, la, lnsub, lbirth, lspace)?;
                        }
                        self.set_dead_len(slot, len)?;
                        patched += 1;
                    }
                    None => j += 1,
                }
            }
        }
        Ok(patched)
    }

    #[inline(never)]
    fn dead_patch_with_index(
        &mut self,
        idx: &mut DeadIndex,
        remap: &BTreeMap<DiskAddr, Option<DiskAddr>>,
    ) -> Result<Option<u64>, FsError> {
        let mut patched = 0u64;
        for (&old_a, new_opt) in remap {
            if *new_opt == Some(old_a) {
                continue;
            }
            while let Some(&(slot, j)) = idx.by_addr.get(&old_a).and_then(|s| s.last()) {
                let len = idx.slots.get(&slot).map_or(0, |&(_, l)| l);
                if j >= len {
                    return Ok(None);
                }
                let (a, nsub, birth, space) = self.dead_get(slot, j)?;
                if a != old_a {
                    return Ok(None);
                }
                match *new_opt {
                    Some(new_a) => {
                        idx.dirty = true;
                        self.dead_set(slot, j, new_a, nsub, birth, space)?;
                        if let Some(set) = idx.by_addr.get_mut(&old_a) {
                            set.remove(&(slot, j));
                            if set.is_empty() {
                                idx.by_addr.remove(&old_a);
                            }
                        }
                        if new_a.disk == idx.disk {
                            idx.by_addr.entry(new_a).or_default().insert((slot, j));
                        }
                        patched += 1;
                    }
                    None => {
                        let last = len - 1;
                        let tail = if j < last {
                            Some(self.dead_get(slot, last)?)
                        } else {
                            None
                        };
                        idx.dirty = true;
                        if let Some((la, lnsub, lbirth, lspace)) = tail {
                            self.dead_set(slot, j, la, lnsub, lbirth, lspace)?;
                        }
                        self.set_dead_len(slot, last)?;
                        if let Some(entry) = idx.slots.get_mut(&slot) {
                            entry.1 = last;
                        }
                        if let Some(set) = idx.by_addr.get_mut(&old_a) {
                            set.remove(&(slot, j));
                            if set.is_empty() {
                                idx.by_addr.remove(&old_a);
                            }
                        }
                        if let Some((la, _, _, _)) = tail
                            && la.disk == idx.disk
                        {
                            if let Some(set) = idx.by_addr.get_mut(&la) {
                                set.remove(&(slot, last));
                                if set.is_empty() {
                                    idx.by_addr.remove(&la);
                                }
                            }
                            idx.by_addr.entry(la).or_default().insert((slot, j));
                        }
                        patched += 1;
                    }
                }
            }
        }
        Ok(Some(patched))
    }

    /// Patch every snapshot dead list entry matching a key in `remap` (§18.3):
    /// `Some(new_a)` rewrites the entry's address in place; `None` (a dropped
    /// redundant copy) removes the entry by swapping in the tail entry.
    /// Uses the cached per-victim-disk inverted index when available so
    /// multi-step disk evacuations scan each dead list linearly once.
    #[inline(never)]
    pub(crate) fn dead_patch_map(
        &mut self,
        victim: u32,
        remap: &BTreeMap<DiskAddr, Option<DiskAddr>>,
    ) -> Result<u64, FsError> {
        if remap.is_empty() || self.geo.snaps.is_empty() {
            return Ok(0);
        }
        let all_on_victim = remap.keys().all(|a| a.disk == victim);
        if !all_on_victim || self.dead_index.is_none() {
            return self.dead_patch_map_linear(remap);
        }
        let mut idx = match self.dead_index.as_deref_mut().and_then(Option::take) {
            Some(i) if i.disk == victim => i,
            _ => DeadIndex::new(victim),
        };
        let r = self.sync_dead_index(&mut idx).and_then(|()| {
            if let Some(n) = self.dead_patch_with_index(&mut idx, remap)? {
                return Ok((n, true));
            }
            // Stale index detected (e.g. external in-place edit): fall back
            // cleanly to a linear pass and drop the stale cache.
            let n = self.dead_patch_map_linear(remap)?;
            Ok((n, false))
        });
        match r {
            Ok((n, keep)) => {
                if keep && let Some(slot) = self.dead_index.as_deref_mut() {
                    *slot = Some(idx);
                }
                Ok(n)
            }
            Err(e) => {
                if let Some(slot) = self.dead_index.as_deref_mut() {
                    *slot = Some(idx);
                }
                Err(e)
            }
        }
    }
}

impl<L: crate::sync::LockBackend> Ctx<'_, L> {
    /// Smallest inode number in `from..to` that has a non-free shadow record
    /// in any snapshot slot (§18.3).
    pub(crate) fn snap_next_inode(&mut self, from: u64, to: u64) -> Result<Option<u64>, FsError> {
        if from >= to || self.geo.snaps.is_empty() {
            return Ok(None);
        }
        let ipb = self.geo.inodes_per_block();
        let slots: Vec<u16> = self.geo.snaps.iter().map(|s| s.slot).collect();
        let mut best: Option<u64> = None;
        for slot in slots {
            let limit = best.unwrap_or(to);
            if from >= limit {
                break;
            }
            let sh = shadow_ino(slot);
            let base = slot_base(slot);
            let mut lb = base + from / ipb;
            let end_lb = base + limit.div_ceil(ipb).min(DEAD_LB);
            while lb < end_lb {
                let Some((found_lb, _, _)) = self.next_mapped(sh, lb)? else {
                    break;
                };
                if found_lb >= end_lb {
                    break;
                }
                let blk_first = (found_lb - base) * ipb;
                let k_start = from.saturating_sub(blk_first);
                let mut found_in_blk = false;
                for k in k_start..ipb {
                    let ino = blk_first + k;
                    if ino >= limit {
                        break;
                    }
                    if let Some(rec) = self.shadow_get(slot, ino)?
                        && let Some(d) = rec_inode(rec, ino)?
                        && !d.is_free()
                        && d.mode & mode::S_IFMT != 0
                    {
                        best = Some(best.map_or(ino, |b| b.min(ino)));
                        found_in_blk = true;
                        break;
                    }
                }
                if found_in_blk {
                    break;
                }
                lb = found_lb + 1;
            }
        }
        Ok(best)
    }

    /// Sorted unique inode numbers in `from..to` (at most `max`) that have a
    /// non-free shadow record in any snapshot slot (§18.3).
    pub(crate) fn snap_inodes_in_range(
        &mut self,
        from: u64,
        to: u64,
        max: usize,
    ) -> Result<Vec<u64>, FsError> {
        let mut out = Vec::new();
        let mut cur = from;
        while out.len() < max && cur < to {
            let Some(ino) = self.snap_next_inode(cur, to)? else {
                break;
            };
            out.push(ino);
            cur = ino.saturating_add(1);
        }
        Ok(out)
    }

    /// Dead list entry `i` of slot `slot`: `(addr, nsub, birth, space)`.
    fn dead_get(&mut self, slot: u16, i: u64) -> Result<(DiskAddr, u16, u64, u32), FsError> {
        let e = self.dead_rw(slot, entry_index(slot, i), None)?;
        let u32_at = |o: usize| {
            e.get(o..o + 4)
                .and_then(|x| x.try_into().ok())
                .map(u32::from_le_bytes)
        };
        let u64_at = |o: usize| {
            e.get(o..o + 8)
                .and_then(|x| x.try_into().ok())
                .map(u64::from_le_bytes)
        };
        let (disk, space_word, sub, birth) = (
            u32_at(0).ok_or(FsError::Corrupt)?,
            u32_at(4).ok_or(FsError::Corrupt)?,
            u64_at(8).ok_or(FsError::Corrupt)?,
            u64_at(16).ok_or(FsError::Corrupt)?,
        );
        let tag = (space_word >> 20) as u16;
        let nsub = if tag == 0 {
            self.geo.subs_per_block() as u16
        } else {
            tag
        };
        let space = space_word & 0x000F_FFFF;
        Ok((DiskAddr::new(disk, sub), nsub, birth, space))
    }

    /// Whether slot `slot` holds no block of its shadow file.
    fn slot_unmapped(&mut self, slot: u16) -> Result<bool, FsError> {
        let base = slot_base(slot);
        Ok(match self.next_mapped(shadow_ino(slot), base)? {
            Some((lb, ..)) => lb >= base + SLOT_SPAN,
            None => true,
        })
    }

    fn snaptab(&mut self) -> Result<(BlockPtr, tess_format::block::Expect), FsError> {
        let a = self
            .bmap(sysino::SNAPTAB, 0, Create::No)?
            .ok_or(FsError::Inval)?
            .ptr;
        let g = self.inode(sysino::SNAPTAB)?.generation;
        Ok((a, self.expect(BlockType::SnapTab, sysino::SNAPTAB, g, 0)))
    }

    /// The snapshot table: the epoch and the snapshots by id.
    pub(crate) fn read_snaps(&mut self) -> Result<(u64, Vec<Snap>), FsError> {
        match self.inode(sysino::SNAPTAB) {
            Ok(_) => {}
            // Formatted without snapshots.
            Err(FsError::Stale) => return Ok((0, Vec::new())),
            Err(e) => return Err(e),
        }
        let (a, exp) = self.snaptab()?;
        let mut epoch = 0;
        // By id (a map, not a slice sort: kernel stack frames).
        let mut m: BTreeMap<u64, Snap> = BTreeMap::new();
        decode_table::<SnapshotEntry>(self.block(&a, &exp)?, &mut |_, e| {
            if e.state == snap_state::META {
                epoch = e.created_ns;
            } else {
                m.insert(
                    e.id,
                    Snap {
                        id: e.id,
                        slot: e.slot,
                        space: e.space,
                        state: e.state,
                        created_ns: e.created_ns,
                        name: name_of(&e.name),
                    },
                );
            }
            Ok(())
        })?;
        Ok((epoch, m.into_values().collect()))
    }

    fn write_snaps(&mut self, epoch: u64, v: &[Snap]) -> Result<(), FsError> {
        let (a, exp) = self.snaptab()?;
        let mut recs = Vec::new();
        recs.push(SnapshotEntry {
            id: 0,
            state: snap_state::META,
            slot: 0,
            space: 0,
            created_ns: epoch,
            name: [0; 64],
        });
        for s in v {
            let mut name = [0u8; 64];
            for (d, b) in name.iter_mut().zip(&s.name) {
                *d = *b;
            }
            recs.push(SnapshotEntry {
                id: s.id,
                state: s.state,
                slot: s.slot,
                space: s.space,
                created_ns: s.created_ns,
                name,
            });
        }
        self.block_mut(&a, &exp, |pl| {
            encode_table(pl, recs.iter())?;
            Ok(())
        })
    }
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// `(addr, nsub)` entries on the dead list of snapshot slot `slot` (fsck).
    pub(crate) fn dead_blocks(&mut self, slot: u16) -> Result<Vec<(DiskAddr, u16)>, FsError> {
        self.run(|c| {
            let n = c.dead_len(slot)?;
            let mut v = Vec::new();
            for j in 0..n {
                let (a, nsub, _, _) = c.dead_get(slot, j)?;
                v.push((a, nsub));
            }
            Ok(v)
        })
    }

    /// This node's view of the snapshots: the epoch, the table and the
    /// copy targets they make.
    fn set_snaps(&mut self, epoch: u64, v: Vec<Snap>) {
        let non_empty = !v.is_empty();
        if let Some(g) = self.geo_mut() {
            let (global, spaces) = cow_targets(&v);
            g.snap_epoch = epoch;
            g.snap_cow = global;
            g.set_spaces(Some(spaces), None);
            g.snaps = v;
        }
        self.has_snaps
            .store(non_empty, core::sync::atomic::Ordering::Release);
    }

    /// Read the snapshot and fileset tables into the geometry (mount,
    /// barrier regrant, a change of either here).
    pub(crate) fn load_snaps(&mut self) -> Result<(), FsError> {
        let (epoch, v, a, spaces, unlinked) = self.run(|c| {
            let (e, v) = c.read_snaps()?;
            let a = match c.inode(sysino::SNAPTAB) {
                Ok(_) => Some(c.snaptab()?.0.addr[0]),
                Err(_) => None,
            };
            let (spaces, unlinked) = match c.inode(sysino::FSETTAB) {
                Ok(_) => {
                    let fsets = c.filesets()?;
                    (fileset_spaces(&fsets), unlinked_filesets(&fsets))
                }
                Err(FsError::Stale) => (Vec::new(), Vec::new()),
                Err(e) => return Err(e),
            };
            Ok((e, v, a, spaces, unlinked))
        })?;
        self.snaptab_addr = a;
        if let Some(g) = self.geo_mut() {
            g.set_spaces(None, Some(spaces));
            g.set_unlinked_filesets(unlinked);
        }
        self.set_snaps(epoch, v);
        Ok(())
    }

    /// Snapshots, oldest first.
    pub fn snapshots(&mut self) -> Result<Vec<SnapInfo>, FsError> {
        self.ready()?;
        let snaps = self.geometry().ok_or(FsError::Stale)?.snaps.clone();
        let mut out = Vec::new();
        for s in snaps {
            let dead = self.run(|c| c.dead_len(s.slot))?;
            out.push(SnapInfo {
                id: s.id,
                slot: s.slot,
                space: s.space,
                name: s.name,
                created_ns: s.created_ns,
                deleting: s.state == snap_state::DELETING,
                dead_blocks: dead,
            });
        }
        Ok(out)
    }

    /// Bring this node's view of the snapshot table up to date: an empty
    /// operation, which takes the barrier token and re-reads the tables if
    /// it was lost (§18.2). Repeat while `Need*`.
    pub fn refresh(&mut self) -> Result<(), FsError> {
        self.ready()?;
        self.run(|_| Ok(()))
    }

    /// Id of snapshot `name` (valid ones only), as this node knows them.
    pub fn snapshot_id(&self, name: &[u8]) -> Option<u64> {
        self.geometry()?
            .snaps
            .iter()
            .find(|s| s.name == name && s.state == snap_state::VALID)
            .map(|s| s.id)
    }

    /// Create snapshot `name` of the whole file system (§16.1), within
    /// the limits of builds before feature level 7. Returns its id.
    pub fn snapshot_create(&mut self, name: &[u8], now: Ts) -> Result<u64, FsError> {
        self.snapshot_create_in(name, 0, false, now)
    }

    /// Create snapshot `name` of the whole file system (`space` 0) or of
    /// independent fileset `space` (§16.1). `ext`: the cluster runs at
    /// feature level 7 (§18.4), so fileset snapshots, more than 16
    /// snapshots and ids from 2^15 on are allowed. Needs the barrier token
    /// in `Xw`; every node commits first. Returns its id.
    pub fn snapshot_create_in(
        &mut self,
        name: &[u8],
        space: u32,
        ext: bool,
        now: Ts,
    ) -> Result<u64, FsError> {
        self.ready()?;
        if name.is_empty()
            || name.len() > MAX_SNAP_NAME
            || name.contains(&0)
            || name.contains(&b'/')
            || (space != 0 && !ext)
        {
            return Err(FsError::Inval);
        }
        // Earlier changes of this node belong to the snapshot.
        self.sync()?;
        // 1. Its slot and id.
        let (slot, id) = self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let (epoch, v) = c.read_snaps()?;
            if v.iter().any(|s| s.name == name) {
                return Err(FsError::Exist);
            }
            if space != 0
                && !c.filesets()?.iter().any(|e| {
                    e.id == space
                        && e.flags & fset_flags::INDEPENDENT != 0
                        && e.flags & fset_flags::DELETING == 0
                })
            {
                return Err(FsError::Inval);
            }
            // A free slot in the shadow file holding the fewest
            // snapshots: the copy targets of different spaces seldom share
            // a file's token.
            let limit = if ext { MAX_SNAPS } else { LEGACY_SNAPS };
            let held = |f: u16| v.iter().filter(|s| s.slot % SHADOW_FILES == f).count();
            let slot = (0..limit)
                .filter(|i| v.iter().all(|s| s.slot != *i))
                .min_by_key(|i| (held(i % SHADOW_FILES), *i))
                .ok_or(FsError::NoSpace)?;
            // A slot left by a deletion is empty.
            if c.dead_len(slot)? != 0 || !c.slot_unmapped(slot)? {
                return Err(FsError::Busy);
            }
            let id = epoch + 1;
            // Ids name snapshot inodes in the kernel (id << 40).
            if id >= if ext { MAX_SNAP_ID } else { LEGACY_SNAP_ID } {
                return Err(FsError::NoSpace);
            }
            Ok((slot, id))
        })?;
        // 2. What builds before feature level 7 would misread: the
        // descriptor says so first.
        if space != 0 || slot >= LEGACY_SNAPS || id >= LEGACY_SNAP_ID {
            self.need_snap_spaces()?;
        }
        // 3. The entry.
        let (epoch, v) = self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let (epoch, mut v) = c.read_snaps()?;
            if v.iter().any(|s| s.name == name) {
                return Err(FsError::Exist);
            }
            if epoch + 1 != id || v.iter().any(|s| s.slot == slot) {
                return Err(FsError::Busy);
            }
            v.push(Snap {
                id,
                slot,
                space,
                state: snap_state::VALID,
                created_ns: now_ns(now),
                name: name.to_vec(),
            });
            c.write_snaps(id, &v)?;
            Ok((id, v))
        })?;
        self.sync()?;
        self.set_snaps(epoch, v);
        Ok(epoch)
    }

    /// One step of deleting snapshot `name` (§16.1); `true` once it is
    /// gone. Each step is one transaction under the barrier token in
    /// `Xw`, so a deletion interrupted by a crash continues where it was.
    pub fn snapshot_delete_step(&mut self, name: &[u8]) -> Result<bool, FsError> {
        self.ready()?;
        let r = self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let (epoch, mut v) = c.read_snaps()?;
            let i = v
                .iter()
                .position(|s| s.name == name)
                .ok_or(FsError::NoEnt)?;
            let x = v.get(i).cloned().ok_or(FsError::Corrupt)?;
            if x.state == snap_state::VALID {
                // From now on changes copy into the next older snapshot.
                if let Some(s) = v.get_mut(i) {
                    s.state = snap_state::DELETING;
                }
                c.write_snaps(epoch, &v)?;
                return Ok((false, epoch, v));
            }
            let older = i.checked_sub(1).and_then(|j| v.get(j)).cloned();
            let sh = shadow_ino(x.slot);
            let base = slot_base(x.slot);
            let ipb = c.geo.inodes_per_block();
            // 1. Records the older snapshots' views need: each to the
            // nearest older one covering its space.
            if let Some((lb, _, _)) = c
                .next_mapped(sh, base)?
                .filter(|(lb, _, _)| *lb < base + DEAD_LB)
            {
                for k in 0..ipb {
                    let ino = (lb - base) * ipb + k;
                    let Some(r) = c.shadow_get(x.slot, ino)?.map(<[u8]>::to_vec) else {
                        continue;
                    };
                    let p = match rec_inode(&r, ino)? {
                        Some(d) => older_covering(&v, i, c.geo.space_of_fileset(d.fileset)),
                        None => older.clone(),
                    };
                    if let Some(p) = p
                        && !c.shadow_has(p.slot, ino)?
                    {
                        c.shadow_put(p.slot, ino, &r)?;
                    }
                }
                c.free_range(sh, lb, lb + 1)?;
                return Ok((false, epoch, v));
            }
            // 2. The dead list, from the end.
            let len = c.dead_len(x.slot)?;
            if len > 0 {
                let n = len.min(DEAD_BATCH);
                for j in (len - n..len).rev() {
                    let (a, nsub, birth, space) = c.dead_get(x.slot, j)?;
                    match older_covering(&v, i, space) {
                        Some(p) if birth < p.id => c.dead_append(p.slot, a, nsub, birth, space)?,
                        _ => c.free_subblocks(a, nsub)?,
                    }
                }
                c.set_dead_len(x.slot, len - n)?;
                return Ok((false, epoch, v));
            }
            // 3. The slot's own blocks, then the entry.
            if !c.slot_unmapped(x.slot)? {
                c.free_range(sh, base, base + SLOT_SPAN)?;
                return Ok((false, epoch, v));
            }
            v.remove(i);
            c.write_snaps(epoch, &v)?;
            Ok((true, epoch, v))
        });
        let (done, epoch, v) = r?;
        self.sync()?;
        self.set_snaps(epoch, v);
        Ok(done)
    }
}

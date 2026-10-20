//! Snapshots (§16.1): read-only, copy-on-write images of the whole file
//! system.
//!
//! - Every block pointer carries the *birth* epoch of its block: the id of
//!   the newest snapshot taken before it was allocated. A user inode's
//!   block born before the newest valid snapshot (`Geometry::snap_cow`)
//!   is shared with it: it is never changed in place (a write goes to a
//!   new block, after copying the old content) and never freed while the
//!   snapshot exists (it goes to the snapshot's *dead list*).
//! - Before the first change of a user inode's record after the newest
//!   snapshot, the record is copied into that snapshot's *shadow inode
//!   file* (system inode `SNAP_BASE + slot`, records at the inode file's
//!   positions). A slot that was free is recorded as a free marker.
//! - Reading snapshot `s` resolves inode `i` through the shadow files of
//!   `s` and every newer snapshot, then the live record (ditto
//!   resolution); the trees it points to are immutable.
//! - Deleting snapshot `x` (nearest older snapshot `p`): records of `x`
//!   that `p` lacks move to `p` (`p`'s view fell through to them); dead
//!   list entries born before `p` move to `p`'s dead list, the others are
//!   freed; then `x`'s shadow file is emptied. Each step is one
//!   transaction, so a deletion resumes after a crash.
//!
//! Creating and deleting snapshots needs the barrier token in `Xw`: every
//! other node has committed, checkpointed and dropped its cache, and
//! re-reads the snapshot table before its next operation.
//!
//! Shadow files are covered by `InodeObj{shadow ino}`; the snapshot table
//! (inode 11) changes only under the barrier.

use alloc::vec::Vec;

use tess_format::addr::DiskAddr;
use tess_format::block::BlockType;
use tess_format::inode::{self, DiskInode, Ts};
use tess_format::systab::{SnapshotEntry, decode_table, encode_table, snap_state};
use tess_proto::types::{Mode, TokenKey};

use super::bmap::Create;
use super::cache::Loc;
use super::geo::{MAX_SNAPS, Snap, sysino};
use super::ops::{Fs, barrier_key};
use super::{Ctx, FsError};

/// First logical block of a shadow file's dead list (§16.1); records
/// occupy the blocks below it.
const DEAD_LB: u64 = 1 << 32;
/// Bytes per dead list entry: disk (u32), pad, sub (u64), birth (u64).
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
    pub name: Vec<u8>,
    pub created_ns: u64,
    pub deleting: bool,
    /// Records copied into its shadow file, and blocks only it holds.
    pub dead_blocks: u64,
}

pub fn shadow_ino(slot: u16) -> u64 {
    sysino::SNAP_BASE + u64::from(slot)
}

fn shadow_key(slot: u16) -> TokenKey {
    TokenKey::InodeObj {
        ino: shadow_ino(slot),
    }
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

impl Ctx<'_> {
    /// Whether block pointer `p` of inode `ino` is shared with a snapshot.
    pub(crate) fn shared(&self, ino: u64, p: &tess_format::addr::BlockPtr) -> bool {
        snapped(ino) && !p.is_hole() && p.birth < self.geo.snap_cow
    }

    /// Give up block `a` (born `birth`) of inode `ino`: freed, unless a
    /// snapshot shares it (then the newest one keeps it on its dead list).
    pub(crate) fn release(&mut self, ino: u64, a: DiskAddr, birth: u64) -> Result<(), FsError> {
        if snapped(ino) && birth < self.geo.snap_cow {
            // Appended at the end of the operation (snap_flush).
            self.snap_dead.push((a, birth));
            return Ok(());
        }
        self.free_block(a)
    }

    /// [`Ctx::release`] of every copy of block `p`.
    pub(crate) fn release_ptr(
        &mut self,
        ino: u64,
        p: &tess_format::addr::BlockPtr,
    ) -> Result<(), FsError> {
        for (_, a) in p.replicas() {
            self.release(ino, *a, p.birth)?;
        }
        Ok(())
    }

    /// The deferred snapshot work of this operation: record copies and
    /// dead list appends (§16.1).
    pub(crate) fn snap_flush(&mut self) -> Result<(), FsError> {
        if self.snap_recs.is_empty() && self.snap_dead.is_empty() {
            return Ok(());
        }
        let id = self.geo.snap_cow;
        let slot = self.snap_slot(id)?;
        let recs = core::mem::take(&mut self.snap_recs);
        for (ino, rec) in &recs {
            if self.shadow_has(slot, *ino)? {
                continue;
            }
            // A snapshot being deleted that is newer than this one may
            // hold what this one sees.
            let newer: Vec<u16> = self
                .geo
                .snaps
                .iter()
                .filter(|s| s.id > id)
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
        for (a, birth) in &dead {
            self.dead_append(slot, *a, *birth)?;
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

    /// Location of the record of `ino` in shadow file `slot` (unit and
    /// offset), allocating its block with `create`. `None`: not mapped.
    fn shadow_loc(
        &mut self,
        slot: u16,
        ino: u64,
        create: bool,
    ) -> Result<Option<(Loc, usize)>, FsError> {
        let sh = shadow_ino(slot);
        let ipb = self.geo.inodes_per_block();
        let lb = ino / ipb;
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

    /// The record of `ino` in shadow file `slot`, if one was copied.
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

    /// The record `ino` has in the view of snapshot `id`: the first copy
    /// in the shadow files of it and the newer snapshots, `None` for the
    /// live record.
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

    /// Record of `ino` as snapshot slot `view` sees it.
    pub(crate) fn view_rec(&mut self, view: u16, ino: u64) -> Result<&[u8], FsError> {
        let id = self
            .geo
            .snaps
            .iter()
            .find(|s| s.slot == view)
            .map(|s| s.id)
            .ok_or(FsError::Stale)?;
        match self.view_rec_slot(id, ino)? {
            Some(slot) => self.shadow_get(slot, ino)?.ok_or(FsError::Corrupt),
            None => self.live_rec(ino),
        }
    }

    /// Before the first change of user inode `ino` after the newest
    /// snapshot: keep its record as it is now, copied into that
    /// snapshot's shadow file at the end of the operation (§16.1).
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
        let lb = DEAD_LB + i / per;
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

    /// Entries of a dead list never straddle units: the unit size is a
    /// multiple of the entry size? It is not (2 KiB / 24), so an entry is
    /// split across units when needed; read and write it in two parts.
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

    /// Append block `a` (born `birth`) to the dead list of snapshot slot
    /// `slot`; its length is the shadow inode's `size`.
    fn dead_append(&mut self, slot: u16, a: DiskAddr, birth: u64) -> Result<(), FsError> {
        let sh = shadow_ino(slot);
        let n = self.inode(sh)?.size;
        let mut e = [0u8; DEAD_ENT];
        e[0..4].copy_from_slice(&a.disk.to_le_bytes());
        e[8..16].copy_from_slice(&a.sub.to_le_bytes());
        e[16..24].copy_from_slice(&birth.to_le_bytes());
        self.dead_rw(slot, n, Some(e))?;
        // Mapping the entry may have changed the shadow inode (levels,
        // nsub): read it again.
        let mut d = self.inode(sh)?;
        d.size = n + 1;
        self.put_inode(sh, &d)
    }

    fn dead_get(&mut self, slot: u16, i: u64) -> Result<(DiskAddr, u64), FsError> {
        let e = self.dead_rw(slot, i, None)?;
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
        let (disk, sub, birth) = (
            u32_at(0).ok_or(FsError::Corrupt)?,
            u64_at(8).ok_or(FsError::Corrupt)?,
            u64_at(16).ok_or(FsError::Corrupt)?,
        );
        Ok((DiskAddr::new(disk, sub), birth))
    }

    fn snaptab(
        &mut self,
    ) -> Result<(tess_format::addr::BlockPtr, tess_format::block::Expect), FsError> {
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
        let mut m: alloc::collections::BTreeMap<u64, Snap> = alloc::collections::BTreeMap::new();
        decode_table::<SnapshotEntry>(self.block(&a, &exp)?, &mut |_, e| {
            if e.state == snap_state::META {
                epoch = e.created_ns;
            } else {
                m.insert(
                    e.id,
                    Snap {
                        id: e.id,
                        slot: e.slot,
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

/// The newest snapshot new changes copy into: the newest valid one.
fn cow_target(v: &[Snap]) -> u64 {
    v.iter()
        .filter(|s| s.state == snap_state::VALID)
        .map(|s| s.id)
        .max()
        .unwrap_or(0)
}

impl Fs {
    /// Blocks on the dead list of snapshot slot `slot` (fsck).
    pub(crate) fn dead_blocks(&mut self, slot: u16) -> Result<Vec<DiskAddr>, FsError> {
        self.run(|c| {
            let n = c.inode(shadow_ino(slot))?.size;
            let mut v = Vec::new();
            for j in 0..n {
                v.push(c.dead_get(slot, j)?.0);
            }
            Ok(v)
        })
    }

    /// Read the snapshot table into the geometry (mount, barrier regrant).
    pub(crate) fn load_snaps(&mut self) -> Result<(), FsError> {
        let (epoch, v, a) = self.run(|c| {
            let (e, v) = c.read_snaps()?;
            let a = match c.inode(sysino::SNAPTAB) {
                Ok(_) => Some(c.snaptab()?.0.addr[0]),
                Err(_) => None,
            };
            Ok((e, v, a))
        })?;
        self.snaptab_addr = a;
        if let Some(g) = self.geo_mut() {
            g.snap_epoch = epoch;
            g.snap_cow = cow_target(&v);
            g.snaps = v;
        }
        Ok(())
    }

    /// Snapshots, oldest first.
    pub fn snapshots(&mut self) -> Result<Vec<SnapInfo>, FsError> {
        self.ready()?;
        let snaps = self.geometry().ok_or(FsError::Stale)?.snaps.clone();
        let mut out = Vec::new();
        for s in snaps {
            let dead = self.run(|c| Ok(c.inode(shadow_ino(s.slot))?.size))?;
            out.push(SnapInfo {
                id: s.id,
                slot: s.slot,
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

    /// Create snapshot `name` of the whole file system (§16.1). Needs the
    /// barrier token in `Xw`; every node commits first. Returns its id.
    pub fn snapshot_create(&mut self, name: &[u8], now: Ts) -> Result<u64, FsError> {
        self.ready()?;
        if name.is_empty()
            || name.len() > MAX_SNAP_NAME
            || name.contains(&0)
            || name.contains(&b'/')
        {
            return Err(FsError::Inval);
        }
        // Earlier changes of this node belong to the snapshot.
        self.sync()?;
        let (epoch, v) = self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let (epoch, mut v) = c.read_snaps()?;
            if v.iter().any(|s| s.name == name) {
                return Err(FsError::Exist);
            }
            let slot = (0..MAX_SNAPS)
                .find(|i| v.iter().all(|s| s.slot != *i))
                .ok_or(FsError::NoSpace)?;
            // A slot left by a deletion is empty.
            let sh = c.inode(shadow_ino(slot))?;
            if sh.size != 0 || sh.nsub != 0 {
                return Err(FsError::Busy);
            }
            let id = epoch + 1;
            // Ids name snapshot inodes in the kernel (id << 48).
            if id >= 1 << 15 {
                return Err(FsError::NoSpace);
            }
            v.push(Snap {
                id,
                slot,
                state: snap_state::VALID,
                created_ns: now_ns(now),
                name: name.to_vec(),
            });
            c.write_snaps(id, &v)?;
            Ok((id, v))
        })?;
        self.sync()?;
        if let Some(g) = self.geo_mut() {
            g.snap_epoch = epoch;
            g.snap_cow = cow_target(&v);
            g.snaps = v;
        }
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
            let ipb = c.geo.inodes_per_block();
            // 1. Records the older snapshot's view needs.
            if let Some((lb, _, _)) = c.next_mapped(sh, 0)?.filter(|(lb, _, _)| *lb < DEAD_LB) {
                for k in 0..ipb {
                    let ino = lb * ipb + k;
                    let Some(r) = c.shadow_get(x.slot, ino)?.map(<[u8]>::to_vec) else {
                        continue;
                    };
                    if let Some(p) = &older
                        && !c.shadow_has(p.slot, ino)?
                    {
                        c.shadow_put(p.slot, ino, &r)?;
                    }
                }
                c.free_range(sh, lb, lb + 1)?;
                return Ok((false, epoch, v));
            }
            // 2. The dead list, from the end.
            let mut d = c.inode(sh)?;
            if d.size > 0 {
                let n = d.size.min(DEAD_BATCH);
                for j in (d.size - n..d.size).rev() {
                    let (a, birth) = c.dead_get(x.slot, j)?;
                    match &older {
                        Some(p) if birth < p.id => c.dead_append(p.slot, a, birth)?,
                        _ => c.free_block(a)?,
                    }
                }
                d = c.inode(sh)?;
                d.size -= n;
                c.put_inode(sh, &d)?;
                return Ok((false, epoch, v));
            }
            // 3. The shadow file's own blocks, then the entry.
            if d.nsub != 0 {
                c.free_range(sh, 0, u64::MAX)?;
                return Ok((false, epoch, v));
            }
            v.remove(i);
            c.write_snaps(epoch, &v)?;
            Ok((true, epoch, v))
        });
        let (done, epoch, v) = r?;
        self.sync()?;
        if let Some(g) = self.geo_mut() {
            g.snap_epoch = epoch;
            g.snap_cow = cow_target(&v);
            g.snaps = v;
        }
        Ok(done)
    }
}

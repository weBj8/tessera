//! Quotas (§16.3): space and inode limits per user and group.
//!
//! Each kind (user, group) has one sparse quota file. It holds two kinds of
//! records, 64 bytes each, [`PER_BLOCK`] to a metadata block:
//!
//! - the **limit record** of an id (logical block `id / PER_BLOCK`): hard
//!   and soft limits, grace deadline, and `granted`, the total of usage
//!   and shares handed out to nodes;
//! - one **ledger record** per log slot and id (logical block
//!   `(slot + 1) << 24 | id / PER_BLOCK`): what that node charged (`used`)
//!   and the unused part of its share.
//!
//! A node charges its own ledger only, in the transaction that allocates
//! or frees, so usage is exact and survives crashes through the journal.
//! Ledger blocks of a slot are only ever written by the node that owns
//! the slot: they stay cached in `XW` there and never move. For an id
//! with limits, a node draws shares of up to [`SHARE_BYTES`] from the limit
//! record (`XW` on it, briefly) and charges against them locally (§16.3),
//! so the limit holds across nodes (`granted <= hard`) while nodes rarely
//! touch the shared record. Freed space returns to the local share; a
//! share over twice the chunk goes back to the limit record.

use alloc::vec::Vec;

use tess_format::block::BlockType;
use tess_format::inode::Ts;
use tess_proto::types::{Mode, TokenKey};

use super::bmap::Create;
use super::geo::sysino;
use super::ops::Fs;
use super::{Ctx, FsError};

/// Quota kinds.
pub mod kind {
    pub const USER: u8 = 0;
    pub const GROUP: u8 = 1;
    /// Per fileset (§16.2, §16.3): ids are fileset ids.
    pub const FILESET: u8 = 2;
    /// Per independent fileset inode space (§16.2): stored in `sysino::FSETTAB`.
    pub const SPACE: u8 = 3;
    pub const ALL: [u8; 3] = [USER, GROUP, FILESET];
}

/// Records per quota block.
pub const PER_BLOCK: u64 = 512;
const REC: usize = 64;
/// Ledger blocks of slot `s` start at `(s + 1) << LEDGER_SHIFT`.
const LEDGER_SHIFT: u32 = 24;
/// Share drawn at once (§16.3).
pub const SHARE_BYTES: u64 = 64 << 20;
pub const SHARE_INODES: u64 = 1024;
/// Quota file blocks freed per step of turning quotas off.
const QUOTA_FREE_BATCH: u64 = 1024;
/// Default grace period after a soft limit is exceeded.
pub const GRACE_NS: u64 = 7 * 24 * 3600 * 1_000_000_000;

/// The quota file of `kind`.
pub fn quota_ino(k: u8) -> u64 {
    match k {
        kind::USER => sysino::QUOTA_USER,
        kind::GROUP => sysino::QUOTA_GROUP,
        kind::FILESET => sysino::QUOTA_FILESET,
        _ => sysino::FSETTAB,
    }
}

/// Limits of an id (0 = none).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub hard_bytes: u64,
    pub soft_bytes: u64,
    pub hard_inodes: u64,
    pub soft_inodes: u64,
}

impl Limits {
    fn any(&self) -> bool {
        self.hard_bytes | self.soft_bytes | self.hard_inodes | self.soft_inodes != 0
    }
}

/// Usage and limits of one id, as reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct QuotaEntry {
    pub kind: u8,
    pub id: u32,
    pub used_bytes: u64,
    pub used_inodes: u64,
    pub limits: Limits,
    /// When the soft limit stops being a warning (0 = not over it).
    pub grace_until_ns: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct LimitRec {
    l: Limits,
    grace_bytes: u64,
    grace_inodes: u64,
    granted_bytes: u64,
    granted_inodes: u64,
}

/// What one node charged for an id. `used_*` are two's complement deltas:
/// a node may free space another node charged, so one ledger can go below
/// zero; the sum over all slots (wrapping) is the usage.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Ledger {
    used_bytes: u64,
    used_inodes: u64,
    share_bytes: u64,
    share_inodes: u64,
}

fn rd(b: &[u8], i: usize) -> u64 {
    b.get(i * 8..i * 8 + 8)
        .and_then(|x| x.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

fn wr(b: &mut [u8], i: usize, v: u64) {
    if let Some(x) = b.get_mut(i * 8..i * 8 + 8) {
        x.copy_from_slice(&v.to_le_bytes());
    }
}

impl LimitRec {
    fn decode(b: &[u8]) -> Self {
        Self {
            l: Limits {
                hard_bytes: rd(b, 0),
                soft_bytes: rd(b, 1),
                hard_inodes: rd(b, 2),
                soft_inodes: rd(b, 3),
            },
            grace_bytes: rd(b, 4),
            grace_inodes: rd(b, 5),
            granted_bytes: rd(b, 6),
            granted_inodes: rd(b, 7),
        }
    }

    fn encode(&self, b: &mut [u8]) {
        for (i, v) in [
            self.l.hard_bytes,
            self.l.soft_bytes,
            self.l.hard_inodes,
            self.l.soft_inodes,
            self.grace_bytes,
            self.grace_inodes,
            self.granted_bytes,
            self.granted_inodes,
        ]
        .into_iter()
        .enumerate()
        {
            wr(b, i, v);
        }
    }
}

impl Ledger {
    fn decode(b: &[u8]) -> Self {
        Self {
            used_bytes: rd(b, 0),
            used_inodes: rd(b, 1),
            share_bytes: rd(b, 2),
            share_inodes: rd(b, 3),
        }
    }

    fn encode(&self, b: &mut [u8]) {
        for (i, v) in [
            self.used_bytes,
            self.used_inodes,
            self.share_bytes,
            self.share_inodes,
        ]
        .into_iter()
        .enumerate()
        {
            wr(b, i, v);
        }
    }
}

fn now_ns(t: Ts) -> u64 {
    (t.sec.max(0) as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(u64::from(t.nsec))
}

/// Draw from or return to the shared pool for one resource.
/// `share` is the node's unused share after the charge (may be negative).
/// Returns the new share, or `Quota` if the limit does not allow it.
#[allow(clippy::too_many_arguments)]
fn settle(
    share: i128,
    chunk: u64,
    hard: u64,
    soft: u64,
    granted: &mut u64,
    grace: &mut u64,
    now: u64,
    enforce: bool,
) -> Result<u64, FsError> {
    if hard == 0 && soft == 0 {
        // No limit on this resource: no shares.
        return Ok(0);
    }
    // Near a hard limit shares shrink to what is needed, and unused shares
    // go back at once, so one node's leftover never blocks another (§16.3).
    let near = |granted: u64| hard != 0 && hard.saturating_sub(granted) < 4 * chunk;
    if share < 0 {
        let need = (-share) as u64;
        let room = if hard == 0 {
            u64::MAX
        } else {
            hard.saturating_sub(*granted)
        };
        if need > room && enforce {
            return Err(FsError::Quota);
        }
        let take = if near(*granted) {
            need
        } else {
            need.max(chunk.min(room))
        };
        let after = granted.saturating_add(take);
        if soft != 0 && after > soft {
            if *grace == 0 {
                *grace = now.saturating_add(GRACE_NS);
            } else if now > *grace && enforce {
                return Err(FsError::Quota);
            }
        } else if soft != 0 {
            *grace = 0;
        }
        *granted = after;
        return Ok(take - need);
    }
    let share = share as u64;
    if near(granted.saturating_sub(share)) {
        *granted = granted.saturating_sub(share);
        return Ok(0);
    }
    if share > 2 * chunk {
        let back = share - chunk;
        *granted = granted.saturating_sub(back);
        return Ok(chunk);
    }
    Ok(share)
}

impl<L: crate::sync::LockBackend> Ctx<'_, L> {
    fn qexpect(&self, k: u8, logical: u64) -> tess_format::block::Expect {
        self.expect(BlockType::Quota, quota_ino(k), 1, logical)
    }

    /// Whether this file system has quota files (formatted with them).
    pub(crate) fn quota_on(&mut self) -> Result<bool, FsError> {
        self.quota_kind_on(kind::USER)
    }

    /// Whether the quota file of `k` exists (`#[inline(never)]` so `DiskInode`
    /// is not kept on callers' stacks).
    #[inline(never)]
    fn quota_kind_on(&mut self, k: u8) -> Result<bool, FsError> {
        match self.inode(quota_ino(k)) {
            Ok(_) => Ok(true),
            Err(FsError::Stale) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Record `i` of quota block `logical` of `k`, `None` for a hole.
    #[inline(never)]
    fn qrec(&mut self, k: u8, logical: u64, i: usize) -> Result<Option<[u8; REC]>, FsError> {
        let Some(m) = self.bmap(quota_ino(k), logical, Create::No)? else {
            return Ok(None);
        };
        let exp = self.qexpect(k, logical);
        let b = self.block(&m.ptr, &exp)?;
        Ok(b.get(i * REC..(i + 1) * REC)
            .and_then(|x| x.try_into().ok()))
    }

    /// Allocate and zero a new quota block `logical` of `k`.
    #[inline(never)]
    fn alloc_qblock(
        &mut self,
        k: u8,
        logical: u64,
    ) -> Result<tess_format::addr::BlockPtr, FsError> {
        let ino = quota_ino(k);
        let exp = self.qexpect(k, logical);
        let m = self
            .bmap(ino, logical, Create::Meta)?
            .ok_or(FsError::Corrupt)?;
        self.new_block(&m.ptr, &exp, 0, |_| Ok(()))?;
        Ok(m.ptr)
    }

    #[inline(never)]
    fn write_qrec_block(
        &mut self,
        a: &tess_format::addr::BlockPtr,
        k: u8,
        logical: u64,
        i: usize,
        data: &[u8],
    ) -> Result<(), FsError> {
        let exp = self.qexpect(k, logical);
        self.block_mut(a, &exp, |pl| {
            let slot = pl
                .get_mut(i * REC..i * REC + data.len())
                .ok_or(FsError::Corrupt)?;
            slot.copy_from_slice(data);
            Ok(())
        })
    }

    /// Write `data` into the start of record `i` of quota block `logical`
    /// (allocated on first use).
    #[inline(never)]
    fn write_qrec(&mut self, k: u8, logical: u64, i: usize, data: &[u8]) -> Result<(), FsError> {
        let a = match self.bmap(quota_ino(k), logical, Create::No)? {
            Some(m) => m.ptr,
            None => self.alloc_qblock(k, logical)?,
        };
        self.write_qrec_block(&a, k, logical, i, data)
    }

    fn ledger(&mut self, k: u8, slot: u16, id: u32) -> Result<Ledger, FsError> {
        let (lb, i) = ledger_pos(slot, id);
        Ok(self
            .qrec(k, lb, i)?
            .map(|r| Ledger::decode(&r))
            .unwrap_or_default())
    }

    #[inline(never)]
    fn put_ledger(&mut self, k: u8, slot: u16, id: u32, l: Ledger) -> Result<(), FsError> {
        let (lb, i) = ledger_pos(slot, id);
        let mut buf = [0u8; 32];
        l.encode(&mut buf);
        self.write_qrec(k, lb, i, &buf)
    }

    fn limit_rec(&mut self, k: u8, id: u32) -> Result<LimitRec, FsError> {
        let (lb, i) = limit_pos(k, id);
        Ok(self
            .qrec(k, lb, i)?
            .map(|r| LimitRec::decode(&r))
            .unwrap_or_default())
    }

    #[inline(never)]
    fn put_limit_rec(&mut self, k: u8, id: u32, r: LimitRec) -> Result<(), FsError> {
        let (lb, i) = limit_pos(k, id);
        let mut buf = [0u8; REC];
        r.encode(&mut buf);
        self.write_qrec(k, lb, i, &buf)
    }

    /// Charge `inodes` (negative: release) to independent fileset space
    /// `space` (§16.2). Enforced even without file-system quotas; returns
    /// `NoSpace` (`ENOSPC`) when the space hits its `max_inodes` cap.
    pub(crate) fn charge_space(
        &mut self,
        space: u32,
        inodes: i64,
        enforce: bool,
    ) -> Result<(), FsError> {
        if inodes == 0 || space == 0 || !self.has_fileset_links {
            return Ok(());
        }
        let k = kind::SPACE;
        let slot = self.slot;
        if let Some((_, q)) = self
            .tx
            .qdelta
            .iter_mut()
            .rev()
            .find(|(key, _)| *key == (k, space))
        {
            q.inodes = q.inodes.wrapping_add(inodes);
            return Ok(());
        }
        let mut r = self.limit_rec(k, space)?;
        if r.l.hard_inodes == 0 {
            let (lb, i) = ledger_pos(slot, space);
            if let Some(m) = self.bmap(quota_ino(k), lb, Create::No)? {
                let exp = self.qexpect(k, lb);
                let loc = self.unit(&m.ptr)?;
                self.lock(self.block_key(&exp), Mode::Xw, loc)?;
                self.block(&m.ptr, &exp)?;
                self.tx.qdelta.push((
                    (k, space),
                    super::cache::QDelta {
                        lb,
                        addr: m.ptr,
                        i,
                        bytes: 0,
                        inodes,
                    },
                ));
                return Ok(());
            }
        }
        let mut l = self.ledger(k, slot, space)?;
        l.used_inodes = l.used_inodes.wrapping_add_signed(inodes);
        if r.l.hard_inodes != 0 {
            let gi = r.granted_inodes;
            let mut grace = 0;
            l.share_inodes = settle(
                i128::from(l.share_inodes) - i128::from(inodes),
                SHARE_INODES,
                r.l.hard_inodes,
                0,
                &mut r.granted_inodes,
                &mut grace,
                0,
                enforce && inodes > 0,
            )
            .map_err(|e| {
                if e == FsError::Quota {
                    FsError::NoSpace
                } else {
                    e
                }
            })?;
            if gi != r.granted_inodes {
                self.put_limit_rec(k, space, r)?;
            }
        }
        self.put_ledger(k, slot, space, l)
    }

    /// Allocated inodes in independent space `space` across all log slots.
    pub(crate) fn space_inodes_used(&mut self, space: u32) -> Result<u64, FsError> {
        if space == 0 || !self.has_fileset_links {
            return Ok(0);
        }
        let (_, ui, _, _) = self.usage(kind::SPACE, space)?;
        Ok(ui)
    }

    /// Allocated inodes charged to fileset `id` across all log slots when
    /// fileset quotas are enabled, or `None` when quotas are off.
    pub(crate) fn fileset_inodes_used(&mut self, id: u32) -> Result<Option<u64>, FsError> {
        if !self.quota_kind_on(kind::FILESET)? {
            return Ok(None);
        }
        let (_, ui, _, _) = self.usage(kind::FILESET, id)?;
        Ok(Some(ui))
    }

    /// Set the hard inode limit of independent space `space` under the
    /// barrier (`0` = unlimited). Reclaims unused node shares if needed and
    /// refuses a non-zero limit below current allocated `used_inodes`.
    pub(crate) fn set_space_max_inodes(
        &mut self,
        space: u32,
        max_inodes: u64,
    ) -> Result<u64, FsError> {
        let k = kind::SPACE;
        let (_, ui, _, si) = self.usage(k, space)?;
        if max_inodes != 0 && ui > max_inodes {
            return Err(FsError::Inval);
        }
        let mut r = self.limit_rec(k, space)?;
        if max_inodes == 0 {
            if si != 0 {
                for s in 0..self.geo.log_slots as u16 {
                    let mut l = self.ledger(k, s, space)?;
                    if l.share_inodes != 0 {
                        l.share_inodes = 0;
                        self.put_ledger(k, s, space, l)?;
                    }
                }
            }
            r.l.hard_inodes = 0;
            r.granted_inodes = 0;
        } else if ui.saturating_add(si) > max_inodes {
            for s in 0..self.geo.log_slots as u16 {
                let mut l = self.ledger(k, s, space)?;
                if l.share_inodes != 0 {
                    l.share_inodes = 0;
                    self.put_ledger(k, s, space, l)?;
                }
            }
            r.l.hard_inodes = max_inodes;
            r.granted_inodes = ui;
        } else {
            r.l.hard_inodes = max_inodes;
            r.granted_inodes = ui.saturating_add(si);
        }
        self.put_limit_rec(k, space, r)?;
        Ok(ui)
    }

    /// Clear all space ledger and limit entries of deleted independent space `space`.
    pub(crate) fn clear_space_ledger(&mut self, space: u32) -> Result<(), FsError> {
        if space == 0 || !self.has_fileset_links {
            return Ok(());
        }
        let k = kind::SPACE;
        self.tx.qdelta.retain(|(key, _)| *key != (k, space));
        self.cache.qpending.remove(&(k, space));
        for s in 0..self.geo.log_slots as u16 {
            if self.ledger(k, s, space)? != Ledger::default() {
                self.put_ledger(k, s, space, Ledger::default())?;
            }
        }
        let r = self.limit_rec(k, space)?;
        if r.l.any() || r.granted_inodes != 0 || r.granted_bytes != 0 {
            self.put_limit_rec(k, space, LimitRec::default())?;
        }
        Ok(())
    }

    /// Fast path when an id has no quota limits: record a deferred delta if its
    /// ledger block already exists, returning `true` when handled.
    #[inline(never)]
    fn try_push_qdelta(
        &mut self,
        k: u8,
        slot: u16,
        id: u32,
        bytes: i64,
        inodes: i64,
    ) -> Result<bool, FsError> {
        let (lb, i) = ledger_pos(slot, id);
        let Some(m) = self.bmap(quota_ino(k), lb, Create::No)? else {
            return Ok(false);
        };
        let exp = self.qexpect(k, lb);
        let loc = self.unit(&m.ptr)?;
        self.lock(self.block_key(&exp), Mode::Xw, loc)?;
        // Read now (no copy): the fold usually finds it cached.
        self.block(&m.ptr, &exp)?;
        self.tx.qdelta.push((
            (k, id),
            super::cache::QDelta {
                lb,
                addr: m.ptr,
                i,
                bytes,
                inodes,
            },
        ));
        Ok(true)
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn charge_one(
        &mut self,
        k: u8,
        slot: u16,
        id: u32,
        bytes: i64,
        inodes: i64,
        now: Ts,
        enforce: bool,
    ) -> Result<(), FsError> {
        // Charged before in this transaction without limits: add to
        // it (a writeback group charges every block it maps, three
        // ledger lookups each).
        if let Some((_, q)) = self
            .tx
            .qdelta
            .iter_mut()
            .rev()
            .find(|(key, _)| *key == (k, id))
        {
            q.bytes = q.bytes.wrapping_add(bytes);
            q.inodes = q.inodes.wrapping_add(inodes);
            return Ok(());
        }
        let mut r = self.limit_rec(k, id)?;
        if !r.l.any() && self.try_push_qdelta(k, slot, id, bytes, inodes)? {
            // No limits: only usage changes. It is kept aside and
            // folded into the ledger record at the next commit
            // (`Fs::sync`), which needs the block's token in XW:
            // taken now, so the fold never waits for a token.
            return Ok(());
        }
        let mut l = self.ledger(k, slot, id)?;
        l.used_bytes = l.used_bytes.wrapping_add_signed(bytes);
        l.used_inodes = l.used_inodes.wrapping_add_signed(inodes);
        if r.l.any() {
            let (gb, gi) = (r.granted_bytes, r.granted_inodes);
            let t = now_ns(now);
            l.share_bytes = settle(
                i128::from(l.share_bytes) - i128::from(bytes),
                SHARE_BYTES,
                r.l.hard_bytes,
                r.l.soft_bytes,
                &mut r.granted_bytes,
                &mut r.grace_bytes,
                t,
                enforce && bytes > 0,
            )?;
            l.share_inodes = settle(
                i128::from(l.share_inodes) - i128::from(inodes),
                SHARE_INODES,
                r.l.hard_inodes,
                r.l.soft_inodes,
                &mut r.granted_inodes,
                &mut r.grace_inodes,
                t,
                enforce && inodes > 0,
            )?;
            if (gb, gi) != (r.granted_bytes, r.granted_inodes) || soft_changed(&r, t) {
                self.put_limit_rec(k, id, r)?;
            }
        }
        self.put_ledger(k, slot, id, l)
    }

    /// Probe cold quota limit and ledger blocks for all three quota kinds in a
    /// single `Need` round so a cold-cache mutation fetches them in parallel
    /// instead of one kind at a time (§9.5, C5).
    #[inline(never)]
    pub(crate) fn prefetch_quota(&mut self, ids: [u32; 3]) -> Result<(), FsError> {
        let mut need = false;
        let on = match self.quota_on() {
            Ok(v) => v,
            Err(FsError::Need) => return Err(FsError::Need),
            Err(_) => return Ok(()),
        };
        if !on {
            return Ok(());
        }
        let slot = self.slot;
        for (k, id) in kind::ALL.into_iter().zip(ids) {
            if k == kind::FILESET {
                match self.quota_kind_on(k) {
                    Ok(false) => continue,
                    Err(FsError::Need) => {
                        need = true;
                        continue;
                    }
                    Err(_) => continue,
                    Ok(true) => {}
                }
            }
            if matches!(self.limit_rec(k, id), Err(FsError::Need)) {
                need = true;
            }
            let (lb, _) = ledger_pos(slot, id);
            match self.bmap(quota_ino(k), lb, Create::No) {
                Ok(Some(m)) => {
                    let exp = self.qexpect(k, lb);
                    if matches!(self.block(&m.ptr, &exp), Err(FsError::Need)) {
                        need = true;
                    }
                }
                Err(FsError::Need) => need = true,
                _ => {}
            }
        }
        if need {
            return Err(FsError::Need);
        }
        Ok(())
    }

    /// Charge `bytes`/`inodes` (negative: release) to `uid` and `gid` in
    /// this node's ledgers; with `enforce`, fail with `Quota` rather than
    /// exceed a limit.
    #[inline(never)]
    pub(crate) fn charge(
        &mut self,
        ids: [u32; 3],
        bytes: i64,
        inodes: i64,
        now: Ts,
        enforce: bool,
    ) -> Result<(), FsError> {
        if (bytes == 0 && inodes == 0) || !self.quota_on()? {
            return Ok(());
        }
        self.prefetch_quota(ids)?;
        let slot = self.slot;
        for (k, id) in kind::ALL.into_iter().zip(ids) {
            if k == kind::FILESET && !self.quota_kind_on(k)? {
                continue;
            }
            self.charge_one(k, slot, id, bytes, inodes, now, enforce)?;
        }
        Ok(())
    }

    /// Fold the usage changes kept aside ([`super::cache::Cache::qpending`])
    /// into this node's ledger records; the caller clears them once the
    /// transaction is applied.
    pub(crate) fn fold_quota(&mut self) -> Result<(), FsError> {
        let pending: Vec<_> = self
            .cache
            .qpending
            .snapshot_all()
            .into_iter()
            .map(|(k, d)| (k.0, d))
            .collect();
        for (k, d) in pending {
            let exp = self.qexpect(k, d.lb);
            self.block_mut(&d.addr, &exp, |pl| {
                let r = pl
                    .get_mut(d.i * REC..(d.i + 1) * REC)
                    .ok_or(FsError::Corrupt)?;
                let mut l = Ledger::decode(r);
                l.used_bytes = l.used_bytes.wrapping_add_signed(d.bytes);
                l.used_inodes = l.used_inodes.wrapping_add_signed(d.inodes);
                l.encode(r);
                Ok(())
            })?;
        }
        Ok(())
    }

    /// Usage of `id` summed over every slot's ledger (and this node's
    /// changes not folded in yet).
    fn usage(&mut self, k: u8, id: u32) -> Result<(u64, u64, u64, u64), FsError> {
        let (mut ub, mut ui, mut sb, mut si) = (0u64, 0u64, 0u64, 0u64);
        if let Some(d) = self.cache.qpending.get(&(k, id)) {
            ub = ub.wrapping_add_signed(d.bytes);
            ui = ui.wrapping_add_signed(d.inodes);
        }
        for s in 0..self.geo.log_slots as u16 {
            let l = self.ledger(k, s, id)?;
            ub = ub.wrapping_add(l.used_bytes);
            ui = ui.wrapping_add(l.used_inodes);
            sb = sb.saturating_add(l.share_bytes);
            si = si.saturating_add(l.share_inodes);
        }
        Ok((ub, ui, sb, si))
    }

    /// Logical blocks of quota file `k` mapped in `[from, to)`.
    fn qblocks(&mut self, k: u8, from: u64, to: u64) -> Result<Vec<u64>, FsError> {
        self.mapped_logicals(quota_ino(k), from, to)
    }
}

/// Grace deadlines are written with the granted totals; nothing else to
/// store per charge.
fn soft_changed(_r: &LimitRec, _now: u64) -> bool {
    false
}

fn ledger_pos(slot: u16, id: u32) -> (u64, usize) {
    (
        ((u64::from(slot) + 1) << LEDGER_SHIFT) | (u64::from(id) / PER_BLOCK),
        (u64::from(id) % PER_BLOCK) as usize,
    )
}

fn limit_pos(k: u8, id: u32) -> (u64, usize) {
    let base = u64::from(k == kind::SPACE);
    (
        base + u64::from(id) / PER_BLOCK,
        (u64::from(id) % PER_BLOCK) as usize,
    )
}

impl<L: crate::sync::LockBackend> Fs<L> {
    /// Whether this file system keeps quotas (it has its quota files,
    /// §16.3).
    pub fn quota_enabled(&mut self) -> Result<bool, FsError> {
        self.ready()?;
        self.run(|c| c.quota_on())
    }

    /// One step of turning quotas on or off (`tess-tools quota`, §16.3),
    /// on an offline mount with every other log slot clean; returns
    /// whether it is done (call again until it is). On makes the empty
    /// quota files: their ledgers then say nothing is used, and an fsck
    /// with repair recounts them from the inodes. Off frees the quota
    /// files' blocks, a bounded batch per step, then their records.
    pub fn quota_switch_step(&mut self, on: bool, now: Ts) -> Result<bool, FsError> {
        self.ready()?;
        let r = self.freeing(|f| {
            f.run(|c| {
                for k in kind::ALL {
                    let ino = quota_ino(k);
                    let have = c.quota_kind_on(k)?;
                    if on {
                        if !have {
                            let d = super::mkfs::sys_inode(tess_format::inode::mode::S_IFREG, now);
                            c.put_inode(ino, &d)?;
                        }
                        continue;
                    }
                    if !have {
                        continue;
                    }
                    let mut left = QUOTA_FREE_BATCH;
                    c.free_range_budget(ino, 0, u64::MAX, &mut left)?;
                    if left == 0 {
                        return Ok(false);
                    }
                    // A system inode stays allocated in the inode map: only
                    // its record goes.
                    let mut d = c.inode(ino)?;
                    d.mode = 0;
                    d.size = 0;
                    d.levels = 0;
                    d.flags = 0;
                    d.xattr_len = 0;
                    c.put_inode(ino, &d)?;
                    let rec = c.rec_mut(ino)?;
                    tess_format::inode::tail_mut(rec)?.fill(0);
                    tess_format::inode::reseal_record(rec)?;
                }
                Ok(true)
            })
        })?;
        self.sync()?;
        Ok(r)
    }

    /// Set the limits of `id` (§16.3). The granted total is recomputed
    /// from every node's ledger, so the limit holds from now on.
    pub fn set_quota(&mut self, k: u8, id: u32, l: Limits, now: Ts) -> Result<(), FsError> {
        self.ready()?;
        if k > kind::FILESET {
            return Err(FsError::Inval);
        }
        self.run(|c| {
            if !c.quota_kind_on(k)? {
                return Err(FsError::Inval);
            }
            let (ub, ui, sb, si) = c.usage(k, id)?;
            let mut r = c.limit_rec(k, id)?;
            r.l = l;
            r.granted_bytes = ub.saturating_add(sb);
            r.granted_inodes = ui.saturating_add(si);
            let t = now_ns(now);
            for (soft, used, grace) in [
                (l.soft_bytes, ub, &mut r.grace_bytes),
                (l.soft_inodes, ui, &mut r.grace_inodes),
            ] {
                *grace = if soft != 0 && used > soft {
                    t.saturating_add(GRACE_NS)
                } else {
                    0
                };
            }
            c.put_limit_rec(k, id, r)
        })
    }

    /// Usage and limits of `id`.
    pub fn get_quota(&mut self, k: u8, id: u32) -> Result<QuotaEntry, FsError> {
        self.ready()?;
        self.run(|c| {
            if !c.quota_kind_on(k)? {
                return Err(FsError::Inval);
            }
            let (ub, ui, _, _) = c.usage(k, id)?;
            let r = c.limit_rec(k, id)?;
            Ok(QuotaEntry {
                kind: k,
                id,
                used_bytes: ub,
                used_inodes: ui,
                limits: r.l,
                grace_until_ns: r.grace_bytes.max(r.grace_inodes),
            })
        })
    }

    /// Bytes and inodes charged to fileset `id` (§16.2), `None` when the
    /// file system has no quotas: nothing is counted then (§16.3), and a
    /// fileset listing shows no usage rather than failing.
    pub fn fileset_usage(&mut self, id: u32) -> Result<Option<(u64, u64)>, FsError> {
        self.ready()?;
        self.run(|c| {
            if !c.quota_kind_on(kind::FILESET)? {
                return Ok(None);
            }
            let (bytes, inodes, _, _) = c.usage(kind::FILESET, id)?;
            Ok(Some((bytes, inodes)))
        })
    }

    /// Every id of `k` with usage or limits (§18.1 `tess quota report`).
    /// A missing block does not stop the walk: every read it can see is
    /// queued before it fails with `Need` (one read per retry made a
    /// report over thousands of ids take thousands of retries).
    pub fn report_quota(&mut self, k: u8) -> Result<Vec<QuotaEntry>, FsError> {
        self.ready()?;
        let slots = self.geometry().ok_or(FsError::Stale)?.log_slots as u64;
        let mut ids: alloc::collections::BTreeSet<u32> = alloc::collections::BTreeSet::new();
        // Ids charged here whose usage is not in a ledger record yet.
        for (kk, id) in self.cache.qpending.snapshot_keys() {
            if kk == k {
                ids.insert(id);
            }
        }
        let mut need = false;
        for s in 0..=slots {
            let from = (s << LEDGER_SHIFT) + u64::from(s == 0 && k == kind::SPACE);
            let to = (s + 1) << LEDGER_SHIFT;
            let blocks = match self.run(|c| {
                if !c.quota_kind_on(k)? {
                    return Err(FsError::Inval);
                }
                c.qblocks(k, from, to)
            }) {
                Err(FsError::Need) => {
                    need = true;
                    continue;
                }
                r => r?,
            };
            for lb in blocks {
                let base = ((lb & ((1 << LEDGER_SHIFT) - 1))
                    - u64::from(s == 0 && k == kind::SPACE))
                    * PER_BLOCK;
                let recs = match self.run(|c| {
                    let m = c
                        .bmap(quota_ino(k), lb, Create::No)?
                        .ok_or(FsError::Corrupt)?;
                    let exp = c.qexpect(k, lb);
                    let b = c.block(&m.ptr, &exp)?;
                    let mut v = Vec::new();
                    for i in 0..PER_BLOCK as usize {
                        if b.get(i * REC..(i + 1) * REC)
                            .is_some_and(|r| r.iter().any(|x| *x != 0))
                        {
                            v.push(i as u64);
                        }
                    }
                    Ok(v)
                }) {
                    Err(FsError::Need) => {
                        need = true;
                        continue;
                    }
                    r => r?,
                };
                for i in recs {
                    if let Ok(id) = u32::try_from(base + i) {
                        ids.insert(id);
                    }
                }
            }
        }
        if need {
            return Err(FsError::Need);
        }
        let mut out = Vec::new();
        for id in ids {
            match self.get_quota(k, id) {
                Err(FsError::Need) => need = true,
                r => {
                    let e = r?;
                    if e.used_bytes != 0 || e.used_inodes != 0 || e.limits.any() {
                        out.push(e);
                    }
                }
            }
        }
        if need {
            return Err(FsError::Need);
        }
        Ok(out)
    }

    /// Rewrite every ledger from a recount (offline check): node `slot`
    /// (this one) gets the whole usage, the others nothing, and no node
    /// keeps a share.
    pub(crate) fn rewrite_quota(
        &mut self,
        k: u8,
        usage: &alloc::collections::BTreeMap<u32, (u64, u64)>,
    ) -> Result<u64, FsError> {
        let slots = self.geometry().ok_or(FsError::Stale)?.log_slots as u16;
        let mut fixed = 0;
        let mut ids: alloc::collections::BTreeSet<u32> = alloc::collections::BTreeSet::new();
        for id in usage.keys() {
            ids.insert(*id);
        }
        for e in self.report_quota(k)? {
            ids.insert(e.id);
        }
        for id in ids {
            let (ub, ui) = usage.get(&id).copied().unwrap_or_default();
            let own = self.slot();
            let changed = self.run(|c| {
                let mut changed = false;
                for s in 0..slots {
                    let want = if s == own {
                        Ledger {
                            used_bytes: ub,
                            used_inodes: ui,
                            ..Ledger::default()
                        }
                    } else {
                        Ledger::default()
                    };
                    let have = c.ledger(k, s, id)?;
                    if have != want {
                        changed = true;
                        if have != Ledger::default() || want != Ledger::default() {
                            c.put_ledger(k, s, id, want)?;
                        }
                    }
                }
                let mut r = c.limit_rec(k, id)?;
                if r.l.any() && (r.granted_bytes, r.granted_inodes) != (ub, ui) {
                    r.granted_bytes = ub;
                    r.granted_inodes = ui;
                    c.put_limit_rec(k, id, r)?;
                }
                Ok(changed)
            })?;
            fixed += u64::from(changed);
        }
        Ok(fixed)
    }

    /// Logical blocks of every slot's ledgers of `k` (offline check).
    pub(crate) fn ledger_blocks(&mut self, k: u8) -> Result<Vec<u64>, FsError> {
        let slots = u64::from(self.geometry().ok_or(FsError::Stale)?.log_slots);
        self.run(|c| {
            let mut v = Vec::new();
            for s in 0..slots {
                let from = (s + 1) << LEDGER_SHIFT;
                v.extend(c.qblocks(k, from, from + (1 << LEDGER_SHIFT))?);
            }
            Ok(v)
        })
    }

    /// What the records of ledger block `lb` of `k` charged: `(id, bytes,
    /// inodes)` of each record that charged anything (offline check).
    pub(crate) fn ledger_block_usage(
        &mut self,
        k: u8,
        lb: u64,
    ) -> Result<Vec<(u32, u64, u64)>, FsError> {
        self.run(|c| {
            let m = c
                .bmap(quota_ino(k), lb, Create::No)?
                .ok_or(FsError::Corrupt)?;
            let exp = c.qexpect(k, lb);
            let b = c.block(&m.ptr, &exp)?;
            let base = (lb & ((1 << LEDGER_SHIFT) - 1)) * PER_BLOCK;
            let mut v = Vec::new();
            for (i, r) in (0u64..).zip(b.as_chunks::<REC>().0) {
                let l = Ledger::decode(r);
                if (l.used_bytes, l.used_inodes) != (0, 0)
                    && let Ok(id) = u32::try_from(base + i)
                {
                    v.push((id, l.used_bytes, l.used_inodes));
                }
            }
            Ok(v)
        })
    }
}

/// Keys of quota blocks (§9.1): a limit block is shared by every node
/// that charges one of its ids; a ledger block is private to its slot.
pub(crate) fn quota_key(owner: u64, logical: u64) -> Option<TokenKey> {
    let k = match owner {
        sysino::QUOTA_USER => kind::USER,
        sysino::QUOTA_GROUP => kind::GROUP,
        sysino::QUOTA_FILESET => kind::FILESET,
        sysino::FSETTAB if logical >= 1 => kind::SPACE,
        _ => return None,
    };
    Some(TokenKey::Quota {
        kind: k,
        id: u32::try_from(logical).ok()?,
    })
}

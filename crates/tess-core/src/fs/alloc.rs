//! Block and inode allocation (§7.7, §10.1, §7.5).
//!
//! Blocks are allocated as whole blocks from the regions this node uses,
//! striping across disks round-robin. Freed blocks are quarantined until
//! the journal holding the free is durable, so they are never reused
//! before the free could be replayed (§7.7).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use tess_format::addr::{BlockPtr, DiskAddr};
use tess_format::block::BlockType;
use tess_format::inomap::{INOS_PER_REGION, InoMap, InoMapRef, InoState};
use tess_format::region::{Segment, SegmentRef};

use crate::sync::{CellLock, CoreMutex, CoreRwLock, LockBackend, lock_class};

use super::bmap::Create;
use super::geo::{Use, sysino};
use super::{Ctx, FsError};

/// Number of independent allocation-region lock stripes (§11.2, §11.10).
pub const ALLOC_STRIPES: usize = 64;

/// Free blocks only operations that free space may take (§10.6), as this
/// node counts them.
pub const RESERVE_BLOCKS: u64 = 64;

/// Default unreserved dirty-data budget chunk (physical blocks) requested per
/// top-up from the allocation manager (§10.6, §10.7).
pub const DIRTY_BUDGET_CHUNK: u64 = 1024;

/// Maximum adaptive step (physical blocks) added per dirty-data budget top-up
/// (§10.6, §10.7): 1 GiB of 64 KiB blocks.
pub const DIRTY_BUDGET_MAX_STEP: u64 = 16_384;

/// A contiguous run of wholly free 64 KiB blocks on one disk ready to be
/// discarded (`NsdDiscard`, §18.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrimSpan {
    pub disk: u32,
    pub start_block: u64,
    pub n_blocks: u64,
    /// Absolute byte offset on the NSD (`d.data_start + start_block * block_size`).
    pub byte_off: u64,
    /// Byte length (`n_blocks * block_size`).
    pub byte_len: u64,
}

/// What [`Ctx::count_free`] counted.
#[derive(Debug, Default)]
pub struct Counted {
    pub free: u64,
    pub segs: Vec<tess_proto::msg::AllocSeg>,
    pub inos: Vec<(u32, u32)>,
}

/// A count of the maps in progress ([`Ctx::count_free`]): what it counted
/// so far, kept up to date by the operations applied meanwhile.
#[derive(Debug, Default)]
pub struct Partial {
    segs: BTreeMap<(u32, u32), u32>,
    inos: BTreeMap<u32, u32>,
}

/// Independent per-region data/metadata allocation cursors (§10.1, §11.2).
#[derive(Debug, Clone, Default)]
pub struct RegionAlloc {
    /// Next disk index within this region's stripe order.
    pub next_disk: usize,
    /// Next whole block to try per disk in this region.
    pub hint: BTreeMap<u32, u64>,
    /// Recently fragmented block to pack subblocks into per disk in this region.
    pub sub_hint: BTreeMap<u32, u64>,
}

/// Saved allocation cursors.
pub struct Cursor {
    pool_region: BTreeMap<u16, usize>,
    region_alloc: BTreeMap<u32, RegionAlloc>,
    ino_hint: BTreeMap<u32, u64>,
    ino_unit: BTreeMap<u32, u64>,
}

/// One allocation-region lock stripe (`region_id & 63`, §11.2).
#[derive(Debug, Default)]
struct AllocStripe {
    /// Per-region sharded allocation cursors (`region -> RegionAlloc`).
    region_alloc: BTreeMap<u32, RegionAlloc>,
    /// Next inode to try per inode region.
    ino_hint: BTreeMap<u32, u64>,
    /// Per-inode-region last record-unit inode cursor (packs all slots of an
    /// `InodeRec` unit densely even while concurrent threads spread across regions).
    ino_unit: BTreeMap<u32, u64>,
}

/// Cold / commit-time global allocator state guarded by `ALLOC_GLOBAL`.
#[derive(Debug, Default)]
pub struct AllocGlobal {
    /// Preferred region index per allocation pool (`u16::MAX` for metadata).
    pub pool_region: BTreeMap<u16, usize>,
    /// `(disk, block) -> (subblock_mask, whole_freed_count)` freed since the
    /// last durable journal commit (§10.3).
    pub quarantine: BTreeMap<(u32, u64), (u32, u32)>,
    /// Subblock spans freed by a commit whose I/O runs on (`sync_begin`).
    pub committing: BTreeMap<(u32, u64), (u32, u32)>,
    /// `(disk, start_block, end_block)` spans currently undergoing discard I/O
    /// outside `meta_rwsem` (§18.2); blocked from local allocation until done.
    pub trim_busy: Vec<(u32, u64, u64)>,
    /// Per-disk local free block count (mount count plus committed changes).
    pub disk_free: BTreeMap<u32, u64>,
    /// Set when a non-freeing data allocation hits `FsError::NoSpace` (§17.3).
    pub data_nospace: bool,
    /// Legacy exclusive-path freeing flag (concurrent paths use `Ctx::freeing`).
    pub freeing: bool,
    /// Disks that are down (their NSDs, §6.4).
    pub down: BTreeSet<u32>,
    /// Of `down`, those being repaired (written, not read, §12.7).
    pub recovering: BTreeSet<u32>,
    /// Keys of `segs` filled by an exclusive-path operation (forgotten on rollback).
    pub segs_added: Vec<(u64, u64)>,
    /// Deferred segment lookups for exclusive-path operations.
    pub seg_wait: alloc::boxed::Box<SegWait>,
    /// Cluster-wide counts of the allocation manager (§10.7).
    pub mgr: alloc::boxed::Box<MgrState>,
    /// The count of the maps in progress.
    counting: Option<alloc::boxed::Box<Partial>>,
    /// A separate, resumable per-disk or per-pool statistics scan.
    stats_counting: Option<(Vec<u32>, alloc::boxed::Box<Partial>)>,
    /// Allocation spread seeds from concurrent creates that upgraded to
    /// exclusive (`NeedExcl`) to grow `INODE_FILE`, so the exclusive retry
    /// grows the same inode region rather than falling back to region 0.
    pending_excl_seeds: alloc::collections::VecDeque<u64>,
}

/// Sharded GPFS-aligned allocator state (§10.1, §11.2, §11.10).
pub struct AllocState<L: LockBackend = CellLock> {
    /// Block regions in preference order (immutable after mount).
    regions: Vec<u32>,
    /// Inode regions in preference order (mutated only under `&mut Fs`).
    ino_regions: Vec<u32>,
    /// 64 independent region lock stripes (`region & 63`).
    stripes: Vec<L::Mutex<AllocStripe>>,
    /// Block pointers and generations of alloc map segments by `(map_ino, logical)`.
    #[allow(clippy::type_complexity)]
    segs: L::RwLock<BTreeMap<(u64, u64), (BlockPtr, u32)>>,
    /// This node's position among the `n_nodes` configured nodes (its log slot).
    pub node_pos: u32,
    pub n_nodes: u32,
    /// Free blocks, from the mount-time scan plus committed changes.
    free_blocks: AtomicU64,
    /// Fast count of quarantined + committing entries (0 skips lock on hot allocs).
    quarantine_count: AtomicUsize,
    /// Fast count of active trim-busy spans (0 skips lock on hot allocs).
    trim_busy_count: AtomicUsize,
    /// Fast count of down disks (0 skips lock on hot allocs).
    down_count: AtomicUsize,
    /// Fast count of `pending_excl_seeds` (0 skips lock on exclusive runs).
    pending_excl_seed_count: AtomicUsize,
    /// Concurrent allocation spread rotor.
    alloc_rotor: AtomicUsize,
    /// Cold/commit-time state.
    global: L::Mutex<AllocGlobal>,
}

impl<L: LockBackend> Default for AllocState<L> {
    fn default() -> Self {
        let mut stripes = Vec::with_capacity(ALLOC_STRIPES);
        for _ in 0..ALLOC_STRIPES {
            stripes.push(L::Mutex::new_in(
                AllocStripe::default(),
                lock_class::ALLOC_STRIPE,
            ));
        }
        Self {
            regions: Vec::new(),
            ino_regions: Vec::new(),
            stripes,
            segs: L::RwLock::new_in(BTreeMap::new(), lock_class::ALLOC_GLOBAL),
            node_pos: 0,
            n_nodes: 0,
            free_blocks: AtomicU64::new(0),
            quarantine_count: AtomicUsize::new(0),
            trim_busy_count: AtomicUsize::new(0),
            down_count: AtomicUsize::new(0),
            pending_excl_seed_count: AtomicUsize::new(0),
            alloc_rotor: AtomicUsize::new(0),
            global: L::Mutex::new_in(AllocGlobal::default(), lock_class::ALLOC_GLOBAL),
        }
    }
}

/// A report sent and not answered yet.
#[derive(Debug, Default)]
pub struct Inflight {
    segs: BTreeMap<(u32, u32), u32>,
    inos: BTreeMap<u32, u32>,
    seed: bool,
    delta_blocks: i64,
    delta_inodes: i64,
    disk_deltas: BTreeMap<u32, i64>,
}

/// The manager's last summary.
#[derive(Debug, Default)]
pub struct MgrView {
    /// Free blocks per disk and region (`u64::MAX`: not known).
    pub regions: BTreeMap<u32, Vec<u64>>,
    /// Free blocks of the disks that take blocks, if every count is known.
    pub base_free: Option<u64>,
    /// Used inodes, if every count is known.
    pub used_inodes: Option<u64>,
    /// `(pool, region)` pairs of `AllocRegion` tokens currently held in `XW`
    /// by nodes other than this one (§10.7).
    pub peer_xw: BTreeSet<(u16, u32)>,
    /// Physical blocks reserved by other nodes' granted unreserved dirty-data
    /// budgets (§10.6, §10.7), deducted from allocatable free-space estimates.
    pub others_dirty: u64,
}

/// Per-pool state for GPFS-style low-space region reclamation (§10.7).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ReclaimPhase {
    #[default]
    Idle,
    /// Sent `NeedAlloc` to refresh `MgrView` and `peer_xw`. `hard` records
    /// whether this reclaim was triggered at or below `hard_mark`.
    RecallPeers { hard: bool },
    /// Downgraded peers' `XW` regions to `RO`; fetching their reported counts.
    FetchAfterRecall { hard: bool },
    /// Synchronized with peers. Once `hard_done` is true, no further reclaim
    /// is triggered until committed free space rises above `low_mark + 64`.
    Synced { hard_done: bool },
}

/// This node's side of the allocation manager (§10.7): what it changed
/// since its last report, its reports in flight, the manager's last
/// summary.
#[derive(Debug, Default)]
pub struct MgrState {
    /// Free full blocks of the segments `(disk, seg)` changed since the
    /// last report (`seg` = `region × segs_per_region + k`).
    pub segs: BTreeMap<(u32, u32), u32>,
    /// Used inodes of the inode regions changed since the last report.
    pub inos: BTreeMap<u32, u32>,
    /// Blocks freed minus blocks allocated since the last report.
    pub delta_blocks: i64,
    /// Per-disk blocks freed minus allocated since the last report.
    pub disk_deltas: BTreeMap<u32, i64>,
    /// Inodes allocated minus inodes freed since the last report.
    pub delta_inodes: i64,
    pub inflight: BTreeMap<u64, Inflight>,
    next_id: u64,
    /// Counts read from disk, sent if the manager asks for a seed.
    pub seed_segs: Vec<tess_proto::msg::AllocSeg>,
    pub seed_inos: Vec<(u32, u32)>,
    /// The manager asked for a seed.
    pub want_seed: bool,
    /// ... and there is none: count the maps again.
    pub recount: bool,
    pub view: Option<MgrView>,
    /// Low-space region reclamation state per pool (§10.7).
    pub reclaim: BTreeMap<u16, ReclaimPhase>,
    /// Unmapped `INODE_FILE` blocks whose growth already triggered a summary
    /// refresh (`NeedAlloc`, §10.1), stored as a set so concurrent creates in
    /// distinct inode regions do not clobber each other into a `NeedAlloc`
    /// livelock.
    pub ifile_checked_lbs: BTreeSet<u64>,
    /// Used inodes as this node counts them (mount count and its own
    /// changes): `statfs` until the manager knows them.
    pub used_local: i64,
    /// Unreserved dirty-data blocks (physical) currently accounted to
    /// buffered writes on this node (§10.6).
    pub dirty_used: u64,
    /// Unreserved dirty-data budget (physical blocks) currently granted by
    /// the allocation manager (§10.6, §10.7).
    pub dirty_grant: u64,
    /// Target dirty-data budget (physical blocks) to request in the next
    /// `AllocReport` (clamped after a short grant; trimmed smoothly as active
    /// dirty blocks drop and reset to 0 once idle).
    pub dirty_want: u64,
    /// Set when active dirty usage crosses the 75% pre-top-up watermark so
    /// background `alloc_work` expands the grant asynchronously before
    /// `write()` stalls; cleared once an `AllocSummary` arrives (§10.6).
    pub dirty_topup_armed: bool,
}

impl MgrState {
    /// A committed transaction's changes.
    pub fn applied(&mut self, eff: &super::cache::Effects) {
        for (k, v) in &eff.seg_free {
            self.segs.insert(*k, *v);
        }
        for (k, v) in &eff.ino_used {
            self.inos.insert(*k, *v);
        }
        let freed = eff.freed.iter().filter(|f| f.whole).count() as i64;
        self.delta_blocks += freed - eff.allocated as i64;
        for f in &eff.freed {
            if f.whole {
                *self.disk_deltas.entry(f.disk).or_insert(0) += 1;
            }
        }
        for &d in &eff.allocated_disks {
            *self.disk_deltas.entry(d).or_insert(0) -= 1;
        }
        self.delta_inodes += eff.ino_delta;
        self.used_local += eff.ino_delta;
    }

    /// Take the next report's entries: a seed page if the manager asked
    /// for one and it is counted, else the changes (at most `max` of
    /// each). Returns `(id, segs, inos, seed)`.
    pub fn take(
        &mut self,
        max: usize,
    ) -> (u64, Vec<tess_proto::msg::AllocSeg>, Vec<(u32, u32)>, bool) {
        let id = self.next_id;
        self.next_id += 1;
        let mut f = Inflight::default();
        let (segs, inos) =
            if self.want_seed && !(self.seed_segs.is_empty() && self.seed_inos.is_empty()) {
                f.seed = true;
                let ns = self.seed_segs.len().min(max);
                let ni = self.seed_inos.len().min(max);
                let segs: Vec<_> = self.seed_segs.drain(..ns).collect();
                let inos: Vec<_> = self.seed_inos.drain(..ni).collect();
                for s in &segs {
                    f.segs.insert((s.disk, s.seg), s.free);
                }
                for (r, u) in &inos {
                    f.inos.insert(*r, *u);
                }
                (segs, inos)
            } else {
                while f.segs.len() < max {
                    let Some((k, v)) = self.segs.pop_first() else {
                        break;
                    };
                    f.segs.insert(k, v);
                }
                while f.inos.len() < max {
                    let Some((k, v)) = self.inos.pop_first() else {
                        break;
                    };
                    f.inos.insert(k, v);
                }
                f.delta_blocks = core::mem::take(&mut self.delta_blocks);
                f.delta_inodes = core::mem::take(&mut self.delta_inodes);
                f.disk_deltas = core::mem::take(&mut self.disk_deltas);
                let segs = f
                    .segs
                    .iter()
                    .map(|((disk, seg), free)| tess_proto::msg::AllocSeg {
                        disk: *disk,
                        seg: *seg,
                        free: *free,
                    })
                    .collect();
                let inos = f.inos.iter().map(|(r, u)| (*r, *u)).collect();
                (segs, inos)
            };
        let seed = f.seed;
        self.inflight.insert(id, f);
        (id, segs, inos, seed)
    }

    /// The answer to report `id`: the manager's summary, or `None` (not
    /// delivered: its entries are sent again unless newer ones are).
    /// `taking` are the disks that take new blocks.
    pub fn done(&mut self, id: u64, sum: Option<tess_proto::msg::AllocSummary>, taking: &[u32]) {
        self.done_ext(id, sum.map(|s| (s, Vec::new())), taking);
    }

    /// [`MgrState::done`] with the peer `XW` region list from `EXT_ALLOC_HELD`.
    pub fn done_ext(
        &mut self,
        id: u64,
        sum: Option<(tess_proto::msg::AllocSummary, Vec<(u16, u32)>)>,
        taking: &[u32],
    ) {
        self.done_full(id, sum.map(|(s, h)| (s, h, self.dirty_grant, 0)), taking);
    }

    /// [`MgrState::done`] with `EXT_ALLOC_HELD`, `EXT_DIRTY_BUDGET` grant, and
    /// `EXT_DIRTY_RESERVED` peer reservation.
    pub fn done_full(
        &mut self,
        id: u64,
        sum: Option<tess_proto::catalog::AllocSummaryFull>,
        taking: &[u32],
    ) {
        let f = self.inflight.remove(&id);
        let Some((sum, peer_xw, dirty_grant, others_dirty)) = sum else {
            if let Some(f) = f {
                if f.seed {
                    for ((disk, seg), free) in f.segs {
                        self.seed_segs
                            .push(tess_proto::msg::AllocSeg { disk, seg, free });
                    }
                    self.seed_inos.extend(f.inos);
                } else {
                    for (k, v) in f.segs {
                        self.segs.entry(k).or_insert(v);
                    }
                    for (k, v) in f.inos {
                        self.inos.entry(k).or_insert(v);
                    }
                    self.delta_blocks += f.delta_blocks;
                    self.delta_inodes += f.delta_inodes;
                    for (d, v) in f.disk_deltas {
                        *self.disk_deltas.entry(d).or_insert(0) += v;
                    }
                }
            }
            for ph in self.reclaim.values_mut() {
                if matches!(
                    ph,
                    ReclaimPhase::RecallPeers { .. } | ReclaimPhase::FetchAfterRecall { .. }
                ) {
                    *ph = ReclaimPhase::Synced { hard_done: true };
                }
            }
            return;
        };
        self.dirty_grant = dirty_grant;
        self.dirty_topup_armed = false;
        // Keep `dirty_want` at least `dirty_used` so surviving nodes
        // re-report their active dirty blocks across an allocation-manager
        // failover, while retaining bounded active headroom across periodic
        // reports and returning idle budget once `dirty_used == 0` (§10.6).
        if self.dirty_used == 0 {
            self.dirty_want = 0;
        } else {
            let keep = self
                .dirty_used
                .saturating_mul(2)
                .saturating_add(DIRTY_BUDGET_CHUNK);
            self.dirty_want = self.dirty_grant.min(keep).max(self.dirty_used);
        }
        let mut v = MgrView {
            others_dirty,
            ..MgrView::default()
        };
        // Inserted one by one: collecting into `BTreeSet` pulls in `driftsort`
        // (4 KiB stack frame, over the 2 KiB kernel limit).
        for pr in peer_xw {
            v.peer_xw.insert(pr);
        }
        for d in sum.disks {
            v.regions.insert(d.disk, d.regions);
        }
        if sum.complete {
            let mut base = Some(0u64);
            for d in taking {
                base = match (base, v.regions.get(d)) {
                    (Some(b), Some(r)) if !r.contains(&u64::MAX) => {
                        Some(b.saturating_add(r.iter().sum::<u64>()))
                    }
                    _ => None,
                };
            }
            v.base_free = base;
            v.used_inodes = Some(sum.used_inodes);
        }
        self.view = Some(v);
        for ph in self.reclaim.values_mut() {
            if let ReclaimPhase::FetchAfterRecall { hard } = *ph {
                *ph = ReclaimPhase::Synced { hard_done: hard };
            }
        }
        self.want_seed = sum.want_seed;
        if !sum.want_seed {
            self.seed_segs = Vec::new();
            self.seed_inos = Vec::new();
            self.recount = false;
        } else if self.seed_segs.is_empty()
            && self.seed_inos.is_empty()
            && !f.is_some_and(|f| f.seed)
        {
            // Asked again after the seed was sent: what it lacks was lost
            // since (a failed node's regions). Count again.
            self.recount = true;
        }
    }

    /// Whether background `alloc_work` should wake early to publish a batch
    /// of local allocations or frees, or to pre-top-up an active dirty-data
    /// budget (§10.6, §10.7).
    pub fn urgent(&self, low_space: bool) -> bool {
        let delta_thresh = if low_space { 32 } else { 1024 };
        self.dirty_topup_armed
            || self.segs.len() > 64
            || self.inos.len() > 16
            || self
                .disk_deltas
                .values()
                .any(|d| d.unsigned_abs() >= delta_thresh)
    }

    /// Whether `self` holds unreported changes for `key` (`AllocRegion` or
    /// `InoRegion`), to be flushed before `XW` on `key` is given up (§10.7).
    pub fn has_region_changes(
        &self,
        key: &tess_proto::types::TokenKey,
        geo: &super::geo::Geometry,
    ) -> bool {
        match *key {
            tess_proto::types::TokenKey::AllocRegion { pool, region } => {
                self.segs.keys().any(|&(disk, seg)| {
                    geo.disk(disk).is_ok_and(|d| {
                        d.pool == pool
                            && u64::from(seg) / geo.segs_per_region(d).max(1) == u64::from(region)
                    })
                })
            }
            tess_proto::types::TokenKey::InoRegion { region } => self.inos.contains_key(&region),
            _ => false,
        }
    }

    /// Whether another report should follow at once: a seed the manager
    /// waits for, or more changes than one report carries.
    pub fn due(&self, max: usize) -> bool {
        (self.want_seed
            && (self.recount || !(self.seed_segs.is_empty() && self.seed_inos.is_empty())))
            || self.segs.len() > max
            || self.inos.len() > max
    }

    fn deltas(&self) -> (i64, i64) {
        let b = self.inflight.values().map(|f| f.delta_blocks).sum::<i64>() + self.delta_blocks;
        let i = self.inflight.values().map(|f| f.delta_inodes).sum::<i64>() + self.delta_inodes;
        (b, i)
    }

    /// Free blocks of the file system: the manager's count minus physical
    /// blocks reserved for other nodes' unreserved dirty-data budgets, plus
    /// this node's changes not yet counted. `None` until it knows all.
    pub fn free_blocks(&self) -> Option<u64> {
        let v = self.view.as_ref()?;
        let base = v.base_free?.saturating_sub(v.others_dirty);
        Some((base as i64).saturating_add(self.deltas().0).max(0) as u64)
    }

    /// Physical blocks reserved by other nodes' granted dirty-data budgets.
    pub fn others_dirty(&self) -> u64 {
        self.view.as_ref().map_or(0, |v| v.others_dirty)
    }

    /// Free blocks on `disk` from the manager's summary plus local deltas.
    pub fn disk_free(&self, disk: u32) -> Option<u64> {
        let r = self.view.as_ref()?.regions.get(&disk)?;
        if r.contains(&u64::MAX) {
            return None;
        }
        let base: u64 = r.iter().copied().sum();
        let inflight: i64 = self
            .inflight
            .values()
            .filter_map(|f| f.disk_deltas.get(&disk))
            .sum();
        let delta = inflight + self.disk_deltas.get(&disk).copied().unwrap_or(0);
        Some((base as i64).saturating_add(delta).max(0) as u64)
    }

    /// Used inodes of the file system (the manager's, else this node's
    /// count).
    pub fn used_inodes(&self) -> u64 {
        match self.view.as_ref().and_then(|v| v.used_inodes) {
            Some(u) => (u as i64).saturating_add(self.deltas().1).max(0) as u64,
            None => self.used_local.max(0) as u64,
        }
    }

    /// Whether the manager counts no free block in region `r` of `disk`.
    pub fn known_full(&self, disk: u32, r: u32) -> bool {
        self.view
            .as_ref()
            .and_then(|v| v.regions.get(&disk))
            .and_then(|x| x.get(r as usize))
            == Some(&0)
    }
}

/// Segments an operation needed that [`AllocState::segs`] did not have
/// (it was dropped by a reload, which no longer counts the free space, so
/// no longer refills it): looked up before the operation runs again, at
/// the top of the stack, never nested in another walk (a create's three
/// nested block map walks overflowed the 16 KiB kernel stack and reset
/// the VM, release2-4).
#[derive(Debug, Default)]
pub struct SegWait {
    /// To look up.
    pub want: Vec<(u64, u64)>,
    /// `want` is being looked up (the walks are not nested).
    pub resolving: bool,
    /// Looked up for the operation running now and still missed (its own
    /// transaction moved or created them: a repair, a disk added): it
    /// looks those up itself, nested. Cleared when an operation completes.
    pub tried: BTreeSet<(u64, u64)>,
}

impl<L: LockBackend> AllocState<L> {
    /// Region preference for `node` among `n_nodes` (see [`region_order`]).
    pub fn new(n_regions: u32, n_ino_regions: u32, node_pos: u32, n_nodes: u32) -> Self {
        Self {
            regions: region_order(n_regions, node_pos, n_nodes),
            ino_regions: region_order(n_ino_regions, node_pos, n_nodes),
            node_pos,
            n_nodes,
            ..Self::default()
        }
    }

    #[inline]
    fn stripe(&self, key: u32) -> Option<&L::Mutex<AllocStripe>> {
        self.stripes.get((key as usize) & (ALLOC_STRIPES - 1))
    }

    /// Expand this node's striped inode region order when `n_ino_regions` grows online (§18.3).
    pub fn grow_ino_regions(&mut self, n_ino_regions: u32) {
        if n_ino_regions as usize > self.ino_regions.len() {
            self.ino_regions = region_order(n_ino_regions, self.node_pos, self.n_nodes);
        }
    }

    #[inline]
    pub fn regions_len(&self) -> usize {
        self.regions.len()
    }

    #[inline]
    pub fn region_at(&self, idx: usize) -> Option<u32> {
        self.regions.get(idx).copied()
    }

    #[inline]
    pub fn ino_regions(&self) -> &[u32] {
        &self.ino_regions
    }

    pub fn next_spread_seed(&self, base: u64) -> u64 {
        let r = self.alloc_rotor.fetch_add(1, Ordering::Relaxed) as u64;
        base.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ r
    }

    /// Remember a concurrent create's spread seed across its `NeedExcl` upgrade.
    pub fn push_pending_excl_seed(&self, seed: u64) {
        if seed == 0 {
            return;
        }
        let mut g = self.global.lock();
        if g.pending_excl_seeds.len() < 64 && !g.pending_excl_seeds.contains(&seed) {
            g.pending_excl_seeds.push_back(seed);
            self.pending_excl_seed_count
                .store(g.pending_excl_seeds.len(), Ordering::Release);
        }
    }

    /// Peek the next pending `NeedExcl` spread seed (0 if none).
    #[inline]
    pub fn peek_pending_excl_seed(&self) -> u64 {
        if self.pending_excl_seed_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.global
            .lock()
            .pending_excl_seeds
            .front()
            .copied()
            .unwrap_or(0)
    }

    /// Remove `seed` from `pending_excl_seeds` once its exclusive transaction commits.
    pub fn consume_pending_excl_seed(&self, seed: u64) {
        if seed == 0 || self.pending_excl_seed_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut g = self.global.lock();
        if let Some(pos) = g.pending_excl_seeds.iter().position(|&s| s == seed) {
            g.pending_excl_seeds.remove(pos);
            self.pending_excl_seed_count
                .store(g.pending_excl_seeds.len(), Ordering::Release);
        }
    }

    // ---- Segment pointer cache (shared RwLock) -----------------------------

    pub fn seg_get(&self, k: &(u64, u64)) -> Option<(BlockPtr, u32)> {
        self.segs.read().get(k).copied()
    }

    pub fn seg_contains(&self, k: &(u64, u64)) -> bool {
        self.segs.read().contains_key(k)
    }

    pub fn seg_insert(&self, k: (u64, u64), v: (BlockPtr, u32)) {
        self.segs.write().insert(k, v);
    }

    pub fn remove_seg(&self, k: &(u64, u64)) {
        self.segs.write().remove(k);
    }

    pub fn clear_segs(&self) {
        self.segs.write().clear();
    }

    pub fn segs_added_len(&self) -> usize {
        self.global.lock().segs_added.len()
    }

    pub fn push_segs_added(&self, k: (u64, u64)) {
        self.global.lock().segs_added.push(k);
    }

    pub fn clear_segs_added(&self) {
        self.global.lock().segs_added.clear();
    }

    pub fn rollback_segs_added(&self, to_len: usize) {
        let mut removed = Vec::new();
        {
            let mut g = self.global.lock();
            while g.segs_added.len() > to_len {
                if let Some(k) = g.segs_added.pop() {
                    removed.push(k);
                }
            }
        }
        if !removed.is_empty() {
            let mut segs = self.segs.write();
            for k in removed {
                segs.remove(&k);
            }
        }
    }

    pub fn clear_seg_wait_tried(&self) {
        self.global.lock().seg_wait.tried.clear();
    }

    pub fn clear_seg_wait(&self) {
        let mut g = self.global.lock();
        g.seg_wait.want.clear();
        g.seg_wait.tried.clear();
    }

    // ---- Down / recovering disk fast checks --------------------------------

    #[inline]
    pub fn has_down(&self) -> bool {
        self.down_count.load(Ordering::Acquire) != 0
    }

    #[inline]
    pub fn is_down(&self, disk: u32) -> bool {
        if self.down_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.global.lock().down.contains(&disk)
    }

    #[inline]
    pub fn is_down_not_recovering(&self, disk: u32) -> bool {
        if self.down_count.load(Ordering::Acquire) == 0 {
            return false;
        }
        let g = self.global.lock();
        g.down.contains(&disk) && !g.recovering.contains(&disk)
    }

    pub fn set_down_disks(&self, down: BTreeSet<u32>, recovering: BTreeSet<u32>) {
        let n = down.len();
        let mut g = self.global.lock();
        g.down = down;
        g.recovering = recovering;
        self.down_count.store(n, Ordering::Release);
    }

    pub fn insert_down(&self, disk: u32) {
        let mut g = self.global.lock();
        if g.down.insert(disk) {
            self.down_count.store(g.down.len(), Ordering::Release);
        }
    }

    pub fn insert_recovering(&self, disk: u32) {
        let mut g = self.global.lock();
        g.recovering.insert(disk);
    }

    pub fn remove_down(&self, disk: u32) {
        let mut g = self.global.lock();
        g.down.remove(&disk);
        g.recovering.remove(&disk);
        self.down_count.store(g.down.len(), Ordering::Release);
    }

    pub fn down_snapshot(&self) -> BTreeSet<u32> {
        if self.down_count.load(Ordering::Acquire) == 0 {
            return BTreeSet::new();
        }
        self.global.lock().down.clone()
    }

    pub fn is_recovering(&self, disk: u32) -> bool {
        self.global.lock().recovering.contains(&disk)
    }

    // ---- Free blocks & global accessors ------------------------------------

    #[inline]
    pub fn free_blocks(&self) -> u64 {
        self.free_blocks.load(Ordering::Acquire)
    }

    #[inline]
    pub fn set_free_blocks(&self, n: u64) {
        self.free_blocks.store(n, Ordering::Release);
    }

    pub fn set_disk_free(&self, disk: u32, n: u64) {
        self.global.lock().disk_free.insert(disk, n);
    }

    pub fn clear_disk_free(&self) {
        self.global.lock().disk_free.clear();
    }

    pub fn data_nospace(&self) -> bool {
        self.global.lock().data_nospace
    }

    pub fn set_data_nospace(&self, v: bool) {
        self.global.lock().data_nospace = v;
    }

    pub fn freeing(&self) -> bool {
        self.global.lock().freeing
    }

    pub fn set_freeing(&self, v: bool) {
        self.global.lock().freeing = v;
    }

    pub fn with_mgr<R>(&self, f: impl FnOnce(&MgrState) -> R) -> R {
        let g = self.global.lock();
        f(&g.mgr)
    }

    pub fn with_mgr_mut<R>(&self, f: impl FnOnce(&mut MgrState) -> R) -> R {
        let mut g = self.global.lock();
        f(&mut g.mgr)
    }

    pub fn clear_counting(&self) {
        let mut g = self.global.lock();
        g.counting = None;
        g.stats_counting = None;
    }

    pub fn is_counting(&self) -> bool {
        let g = self.global.lock();
        g.counting.is_some() || g.stats_counting.is_some()
    }

    // ---- Per-region sharded cursors (64 stripes) ---------------------------

    #[inline]
    fn pool_key(u: Use) -> u16 {
        match u {
            Use::Meta => u16::MAX,
            Use::Data(p) => p,
        }
    }

    #[inline]
    fn next_region_for(&self, u: Use) -> usize {
        self.global
            .lock()
            .pool_region
            .get(&Self::pool_key(u))
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    fn set_next_region_for(&self, u: Use, ri: usize) {
        self.global.lock().pool_region.insert(Self::pool_key(u), ri);
    }

    #[inline]
    fn region_next_disk(&self, r: u32) -> usize {
        self.stripe(r)
            .and_then(|m| m.lock().region_alloc.get(&r).map(|a| a.next_disk))
            .unwrap_or(0)
    }

    #[inline]
    fn set_region_next_disk(&self, r: u32, di: usize) {
        if let Some(m) = self.stripe(r) {
            m.lock().region_alloc.entry(r).or_default().next_disk = di;
        }
    }

    #[inline]
    fn region_hint(&self, r: u32, disk: u32, default: u64) -> u64 {
        self.stripe(r)
            .and_then(|m| {
                m.lock()
                    .region_alloc
                    .get(&r)
                    .and_then(|a| a.hint.get(&disk).copied())
            })
            .unwrap_or(default)
    }

    #[inline]
    fn set_region_hint(&self, r: u32, disk: u32, val: u64) {
        if let Some(m) = self.stripe(r) {
            m.lock()
                .region_alloc
                .entry(r)
                .or_default()
                .hint
                .insert(disk, val);
        }
    }

    #[inline]
    fn region_sub_hint(&self, r: u32, disk: u32, default: u64) -> u64 {
        self.stripe(r)
            .and_then(|m| {
                m.lock()
                    .region_alloc
                    .get(&r)
                    .and_then(|a| a.sub_hint.get(&disk).copied())
            })
            .unwrap_or(default)
    }

    #[inline]
    fn set_region_sub_hint(&self, r: u32, disk: u32, val: u64) {
        if let Some(m) = self.stripe(r) {
            m.lock()
                .region_alloc
                .entry(r)
                .or_default()
                .sub_hint
                .insert(disk, val);
        }
    }

    #[inline]
    pub fn ino_hint_get(&self, r: u32) -> Option<u64> {
        self.stripe(r)?.lock().ino_hint.get(&r).copied()
    }

    #[inline]
    pub fn ino_hint_set(&self, r: u32, v: u64) {
        if let Some(m) = self.stripe(r) {
            m.lock().ino_hint.insert(r, v);
        }
    }

    #[inline]
    pub fn ino_unit_get(&self, pos: u32) -> Option<u64> {
        self.stripe(pos)?.lock().ino_unit.get(&pos).copied()
    }

    #[inline]
    pub fn ino_unit_set(&self, pos: u32, v: u64) {
        if let Some(m) = self.stripe(pos) {
            m.lock().ino_unit.insert(pos, v);
        }
    }

    pub fn clear_ino_hints(&self) {
        for m in &self.stripes {
            let mut st = m.lock();
            st.ino_hint.clear();
            st.ino_unit.clear();
        }
    }

    /// Allocation cursors, restored when a speculative sub-operation rolls back.
    pub fn cursor(&self) -> Cursor {
        let mut region_alloc = BTreeMap::new();
        let mut ino_hint = BTreeMap::new();
        let mut ino_unit = BTreeMap::new();
        for m in &self.stripes {
            let st = m.lock();
            for (&k, v) in &st.region_alloc {
                region_alloc.insert(k, v.clone());
            }
            for (&k, &v) in &st.ino_hint {
                ino_hint.insert(k, v);
            }
            for (&k, &v) in &st.ino_unit {
                ino_unit.insert(k, v);
            }
        }
        let pool_region = self.global.lock().pool_region.clone();
        Cursor {
            pool_region,
            region_alloc,
            ino_hint,
            ino_unit,
        }
    }

    pub fn restore(&self, c: Cursor) {
        for m in &self.stripes {
            let mut st = m.lock();
            st.region_alloc.clear();
            st.ino_hint.clear();
            st.ino_unit.clear();
        }
        for (k, v) in c.region_alloc {
            if let Some(m) = self.stripe(k) {
                m.lock().region_alloc.insert(k, v);
            }
        }
        for (k, v) in c.ino_hint {
            if let Some(m) = self.stripe(k) {
                m.lock().ino_hint.insert(k, v);
            }
        }
        for (k, v) in c.ino_unit {
            if let Some(m) = self.stripe(k) {
                m.lock().ino_unit.insert(k, v);
            }
        }
        self.global.lock().pool_region = c.pool_region;
    }

    /// An operation was applied: update deferred stripe hints, counts, and manager deltas.
    pub fn applied(&self, eff: &super::cache::Effects) {
        if let Some(h) = eff.alloc_hints.as_deref() {
            for &(r, v) in &h.ino_hints {
                if let Some(m) = self.stripe(r) {
                    let mut st = m.lock();
                    let cur = st.ino_hint.get(&r).copied().unwrap_or(0);
                    if v > cur {
                        st.ino_hint.insert(r, v);
                    }
                }
            }
            for &(r, v) in &h.ino_units {
                self.ino_unit_set(r, v);
            }
            for &(r, disk, v) in &h.block_hints {
                self.set_region_hint(r, disk, v);
            }
            for &(r, disk, v) in &h.sub_hints {
                self.set_region_sub_hint(r, disk, v);
            }
            for &(r, di) in &h.disk_rotors {
                self.set_region_next_disk(r, di);
            }
        }
        if eff.seg_free.is_empty()
            && eff.ino_used.is_empty()
            && eff.freed.is_empty()
            && eff.allocated == 0
            && eff.allocated_disks.is_empty()
            && eff.ino_delta == 0
        {
            return;
        }
        let mut g = self.global.lock();
        let AllocGlobal {
            counting,
            stats_counting,
            mgr,
            ..
        } = &mut *g;
        for p in counting
            .iter_mut()
            .chain(stats_counting.iter_mut().map(|(_, partial)| partial))
        {
            for (k, v) in &eff.seg_free {
                if p.segs.contains_key(k) {
                    p.segs.insert(*k, *v);
                }
            }
            for (k, v) in &eff.ino_used {
                if p.inos.contains_key(k) {
                    p.inos.insert(*k, *v);
                }
            }
        }
        mgr.applied(eff);
    }

    pub fn quarantine(&self, freed: &[super::cache::FreedSpan]) {
        if freed.is_empty() {
            return;
        }
        let mut g = self.global.lock();
        for f in freed {
            let e = g.quarantine.entry((f.disk, f.block)).or_insert((0, 0));
            e.0 |= f.mask;
            if f.whole {
                e.1 += 1;
            }
        }
        self.quarantine_count
            .store(g.quarantine.len() + g.committing.len(), Ordering::Release);
    }

    /// Quarantined subblock mask of `(disk, block)` (`0`: none quarantined).
    /// Also returns `u32::MAX` while `(disk, block)` is in an active trim span.
    #[inline]
    pub fn quarantine_mask(&self, disk: u32, block: u64) -> u32 {
        let qn = self.quarantine_count.load(Ordering::Acquire);
        let tn = self.trim_busy_count.load(Ordering::Acquire);
        if qn == 0 && tn == 0 {
            return 0;
        }
        let g = self.global.lock();
        if tn != 0
            && g.trim_busy
                .iter()
                .any(|&(d, s, e)| d == disk && block >= s && block < e)
        {
            return u32::MAX;
        }
        if qn == 0 {
            return 0;
        }
        let q = g.quarantine.get(&(disk, block)).map_or(0, |x| x.0);
        let c = g.committing.get(&(disk, block)).map_or(0, |x| x.0);
        q | c
    }

    /// Whether `(disk, block)` has any quarantined, committing, or active trim entry.
    #[inline]
    pub fn is_quarantined(&self, disk: u32, block: u64) -> bool {
        let qn = self.quarantine_count.load(Ordering::Acquire);
        let tn = self.trim_busy_count.load(Ordering::Acquire);
        if qn == 0 && tn == 0 {
            return false;
        }
        let g = self.global.lock();
        if tn != 0
            && g.trim_busy
                .iter()
                .any(|&(d, s, e)| d == disk && block >= s && block < e)
        {
            return true;
        }
        qn != 0
            && (g.quarantine.contains_key(&(disk, block))
                || g.committing.contains_key(&(disk, block)))
    }

    /// Mark `(disk, start_block, end_block)` spans as actively being discarded
    /// so local allocations skip them until [`Self::trim_busy_remove`] (§18.2).
    pub fn trim_busy_add(&self, spans: &[(u32, u64, u64)]) {
        if spans.is_empty() {
            return;
        }
        let mut g = self.global.lock();
        g.trim_busy.extend_from_slice(spans);
        self.trim_busy_count
            .store(g.trim_busy.len(), Ordering::Release);
    }

    /// Release spans previously passed to [`Self::trim_busy_add`].
    pub fn trim_busy_remove(&self, spans: &[(u32, u64, u64)]) {
        if spans.is_empty() {
            return;
        }
        let mut g = self.global.lock();
        for span in spans {
            if let Some(pos) = g.trim_busy.iter().position(|x| x == span) {
                g.trim_busy.swap_remove(pos);
            }
        }
        self.trim_busy_count
            .store(g.trim_busy.len(), Ordering::Release);
    }

    /// Whether any freed block or subblock awaits commit durability (§8.6).
    #[inline]
    pub fn has_quarantined(&self) -> bool {
        self.quarantine_count.load(Ordering::Acquire) != 0
    }

    /// Account blocks allocated by a committed transaction.
    pub fn allocated(&self, n: u64) {
        if n == 0 {
            return;
        }
        let _ = self
            .free_blocks
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_sub(n))
            });
    }

    /// Account per-disk blocks allocated by a committed transaction.
    pub fn allocated_on(&self, disks: &[u32]) {
        if disks.is_empty() {
            return;
        }
        let mut g = self.global.lock();
        for &d in disks {
            if let Some(f) = g.disk_free.get_mut(&d) {
                *f = f.saturating_sub(1);
            }
        }
    }

    /// Free blocks on `disk`: the manager's count when known, else local.
    pub fn disk_free_estimate(&self, disk: u32) -> u64 {
        let g = self.global.lock();
        g.mgr
            .disk_free(disk)
            .unwrap_or_else(|| g.disk_free.get(&disk).copied().unwrap_or(0))
    }

    /// Free blocks for the reserve (§10.6): the cluster-wide count when the
    /// allocation manager knows it (§10.7), else this node's.
    pub fn free_estimate(&self) -> u64 {
        let local = self.free_blocks.load(Ordering::Acquire);
        self.global.lock().mgr.free_blocks().unwrap_or(local)
    }

    /// Physical blocks reserved by other nodes' granted dirty-data budgets.
    pub fn others_dirty_estimate(&self) -> u64 {
        self.global.lock().mgr.others_dirty()
    }

    /// Whole freed blocks waiting for the next commit.
    pub fn n_quarantined(&self) -> u64 {
        if self.quarantine_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let g = self.global.lock();
        g.quarantine
            .values()
            .chain(g.committing.values())
            .map(|(_, w)| u64::from(*w))
            .sum()
    }

    /// Whole freed blocks on `disk` waiting for the next commit.
    pub fn n_quarantined_disk(&self, disk: u32) -> u64 {
        if self.quarantine_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        let g = self.global.lock();
        g.quarantine
            .iter()
            .chain(g.committing.iter())
            .filter(|&((d, _), _)| *d == disk)
            .map(|(_, (_, w))| u64::from(*w))
            .sum()
    }

    /// The quarantine goes with a commit whose I/O runs on.
    pub fn quarantine_committing(&self) {
        if self.quarantine_count.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut g = self.global.lock();
        let q = core::mem::take(&mut g.quarantine);
        for (k, (m, w)) in q {
            let e = g.committing.entry(k).or_insert((0, 0));
            e.0 |= m;
            e.1 += w;
        }
        self.quarantine_count
            .store(g.quarantine.len() + g.committing.len(), Ordering::Release);
    }

    /// That commit is durable: its freed blocks are reusable.
    pub fn release_committing(&self) -> BTreeSet<(u32, u64)> {
        if self.quarantine_count.load(Ordering::Acquire) == 0 {
            return BTreeSet::new();
        }
        let mut g = self.global.lock();
        let mut out = BTreeSet::new();
        let mut freed_total = 0u64;
        let comm = core::mem::take(&mut g.committing);
        for ((d, b), (m, w)) in comm {
            if w > 0 {
                freed_total += u64::from(w);
                *g.disk_free.entry(d).or_insert(0) += u64::from(w);
            }
            if m == u32::MAX || w > 0 {
                out.insert((d, b));
            }
        }
        self.quarantine_count
            .store(g.quarantine.len() + g.committing.len(), Ordering::Release);
        drop(g);
        if freed_total > 0 {
            self.free_blocks.fetch_add(freed_total, Ordering::AcqRel);
        }
        out
    }

    pub fn release_quarantine(&self) -> BTreeSet<(u32, u64)> {
        if self.quarantine_count.load(Ordering::Acquire) == 0 {
            return BTreeSet::new();
        }
        let mut g = self.global.lock();
        let mut out = BTreeSet::new();
        let mut freed_total = 0u64;
        let q = core::mem::take(&mut g.quarantine);
        for ((d, b), (m, w)) in q {
            if w > 0 {
                freed_total += u64::from(w);
                *g.disk_free.entry(d).or_insert(0) += u64::from(w);
            }
            if m == u32::MAX || w > 0 {
                out.insert((d, b));
            }
        }
        self.quarantine_count
            .store(g.quarantine.len() + g.committing.len(), Ordering::Release);
        drop(g);
        if freed_total > 0 {
            self.free_blocks.fetch_add(freed_total, Ordering::AcqRel);
        }
        out
    }
}

impl<L: LockBackend> Ctx<'_, L> {
    fn sys_gen(&mut self, ino: u64) -> Result<u32, FsError> {
        Ok(self.inode(ino)?.generation)
    }

    /// Look up the segments operations needed into the cache, with nothing
    /// else on the stack (§10.1).
    pub(super) fn resolve_segs(&mut self) -> Result<(), FsError> {
        let empty = match &self.op {
            Some(op) => op.seg_wait_want.is_empty(),
            None => self.alloc.global.lock().seg_wait.want.is_empty(),
        };
        if empty {
            return Ok(());
        }
        if let Some(op) = self.op.as_deref_mut() {
            op.seg_wait_resolving = true;
            let r = self.resolve_segs_in();
            if let Some(op) = self.op.as_deref_mut() {
                op.seg_wait_resolving = false;
            }
            r
        } else {
            self.alloc.global.lock().seg_wait.resolving = true;
            let r = self.resolve_segs_in();
            self.alloc.global.lock().seg_wait.resolving = false;
            r
        }
    }

    #[inline(never)]
    fn resolve_segs_in(&mut self) -> Result<(), FsError> {
        loop {
            let next = match &self.op {
                Some(op) => op.seg_wait_want.last().copied(),
                None => self.alloc.global.lock().seg_wait.want.last().copied(),
            };
            let Some((map, logical)) = next else {
                break;
            };
            if !self.alloc.seg_contains(&(map, logical)) {
                let a = self
                    .bmap(map, logical, Create::No)?
                    .ok_or(FsError::Corrupt)?
                    .ptr;
                let g = self.sys_gen(map)?;
                self.alloc.seg_insert((map, logical), (a, g));
            }
            if let Some(op) = self.op.as_deref_mut() {
                op.seg_wait_tried.insert((map, logical));
                op.seg_wait_want.pop();
            } else {
                let mut gl = self.alloc.global.lock();
                gl.seg_wait.tried.insert((map, logical));
                gl.seg_wait.want.pop();
            }
        }
        Ok(())
    }

    /// Segment `k` of region `r` of disk `d` now has `free` free full
    /// blocks (reported to the allocation manager, §10.7).
    fn seg_changed(&mut self, d: &super::geo::Disk, r: u32, k: u64, free: u32) {
        let spr = self.geo.segs_per_region(d);
        if let Ok(seg) = u32::try_from(u64::from(r) * spr + k) {
            self.tx.x().seg_free.push(((d.index, seg), free));
        }
    }

    /// Address of alloc map segment `k` of `(region, disk)`.
    fn segment(
        &mut self,
        region: u32,
        disk: u32,
        k: u64,
    ) -> Result<(BlockPtr, tess_format::block::Expect), FsError> {
        let (map, logical) = self.geo.seg_logical(region, disk, k)?;
        let (a, g) = match self.alloc.seg_get(&(map, logical)) {
            Some(x) => x,
            None => {
                let defer = if let Some(op) = &self.op {
                    !op.seg_wait_resolving
                        && self.view.is_none()
                        && !op.seg_wait_tried.contains(&(map, logical))
                } else {
                    let gl = self.alloc.global.lock();
                    !gl.seg_wait.resolving
                        && self.view.is_none()
                        && !gl.seg_wait.tried.contains(&(map, logical))
                };
                if defer {
                    if let Some(op) = self.op.as_deref_mut() {
                        if !op.seg_wait_want.contains(&(map, logical)) {
                            op.seg_wait_want.push((map, logical));
                        }
                    } else {
                        let mut gl = self.alloc.global.lock();
                        if !gl.seg_wait.want.contains(&(map, logical)) {
                            gl.seg_wait.want.push((map, logical));
                        }
                    }
                    return Err(FsError::Need);
                }
                let a = self
                    .bmap(map, logical, Create::No)?
                    .ok_or(FsError::Corrupt)?
                    .ptr;
                let g = self.sys_gen(map)?;
                if self.view.is_none() {
                    self.alloc.seg_insert((map, logical), (a, g));
                    if let Some(op) = self.op.as_deref_mut() {
                        op.segs_added.push((map, logical));
                    } else {
                        self.alloc.push_segs_added((map, logical));
                    }
                }
                (a, g)
            }
        };
        Ok((a, self.expect(BlockType::Alloc, map, g, logical)))
    }

    /// Metadata reserve on pool 0 (`system`, §10.6).
    pub fn pool0_meta_reserve(&self) -> u64 {
        self.geo.pool0_meta_reserve()
    }

    /// Estimated free blocks on ready disks taking `Use::Data(pool)`, minus
    /// blocks allocated on those disks by this transaction so far.
    pub fn pool_data_free_estimate(&self, pool: u16) -> u64 {
        let down = self.alloc.down_snapshot();
        let u = Use::Data(pool);
        let base: u64 = self
            .geo
            .disks
            .iter()
            .filter(|d| d.takes(u) && !down.contains(&d.index))
            .map(|d| self.alloc.disk_free_estimate(d.index))
            .sum();
        let taken = self.tx.allocated_on_disks(|d| {
            self.geo
                .disk(d)
                .is_ok_and(|x| x.takes(u) && !down.contains(&x.index))
        });
        base.saturating_sub(taken)
    }

    /// Estimated free blocks on pool 0 disks that take metadata, minus blocks
    /// allocated on those disks by this transaction so far.
    pub fn pool0_meta_free_estimate(&self) -> u64 {
        let down = self.alloc.down_snapshot();
        let base: u64 = self
            .geo
            .disks
            .iter()
            .filter(|d| d.takes(Use::Meta) && !down.contains(&d.index))
            .map(|d| self.alloc.disk_free_estimate(d.index))
            .sum();
        let taken = self.tx.allocated_on_disks(|d| {
            self.geo
                .disk(d)
                .is_ok_and(|x| x.takes(Use::Meta) && !down.contains(&x.index))
        });
        base.saturating_sub(taken)
    }

    /// Whether metadata space in `system` is low.
    pub fn pool0_meta_low(&self) -> bool {
        let grow = super::ops::IFILE_GROW * u64::from(self.geo.repl_meta.max(1));
        let free = self.alloc.free_estimate().saturating_sub(self.tx.allocated);
        free <= RESERVE_BLOCKS.saturating_add(grow)
            || self.pool0_meta_free_estimate() <= self.pool0_meta_reserve().saturating_add(grow)
    }

    /// GPFS-style low-space region reclamation (§10.7).
    #[inline(never)]
    fn reclaim_pool(
        &mut self,
        slot_key: u16,
        pool_filter: Option<u16>,
        cur_free: u64,
        low_mark: u64,
        hard_mark: u64,
    ) -> Result<(), FsError> {
        if self.freeing || !self.locks.is_enabled() {
            return Ok(());
        }
        let has_view = self.alloc.with_mgr(|m| m.view.is_some());
        if !has_view {
            return Ok(());
        }
        let phase = self
            .alloc
            .with_mgr(|m| m.reclaim.get(&slot_key).copied().unwrap_or_default());
        if cur_free > low_mark {
            // Keep an in-progress reclaim intact across multi-block batch
            // retries, and only reset `Synced` once committed free space has
            // recovered past a full max-size mapping batch above `low_mark`.
            let hysteresis = u64::from(super::ops::BULK_MAP_BLOCKS)
                .saturating_mul(u64::from(self.geo.repl_data.max(1)))
                .saturating_add(64);
            if self.tx.allocated == 0
                && matches!(phase, ReclaimPhase::Synced { .. })
                && cur_free > low_mark.saturating_add(hysteresis)
            {
                self.alloc.with_mgr_mut(|m| {
                    m.reclaim.remove(&slot_key);
                });
            }
            return Ok(());
        }
        match phase {
            ReclaimPhase::Idle => {
                self.alloc.with_mgr_mut(|m| {
                    m.reclaim.insert(
                        slot_key,
                        ReclaimPhase::RecallPeers {
                            hard: cur_free <= hard_mark,
                        },
                    );
                });
                Err(FsError::NeedAlloc)
            }
            ReclaimPhase::RecallPeers { hard } => {
                let hard = hard || cur_free <= hard_mark;
                let peer_regions: Vec<(u16, u32)> = self.alloc.with_mgr(|m| {
                    m.view
                        .as_ref()
                        .map(|v| {
                            v.peer_xw
                                .iter()
                                .copied()
                                .filter(|&(p, _)| pool_filter.is_none_or(|want| p == want))
                                .collect()
                        })
                        .unwrap_or_default()
                });
                if peer_regions.is_empty() {
                    self.alloc.with_mgr_mut(|m| {
                        m.reclaim
                            .insert(slot_key, ReclaimPhase::Synced { hard_done: hard });
                    });
                    return Ok(());
                }
                for (pool, r) in peer_regions {
                    let key = tess_proto::types::TokenKey::AllocRegion { pool, region: r };
                    self.need(key, tess_proto::types::Mode::Ro)?;
                }
                self.alloc.with_mgr_mut(|m| {
                    m.reclaim
                        .insert(slot_key, ReclaimPhase::FetchAfterRecall { hard });
                });
                Err(FsError::NeedAlloc)
            }
            ReclaimPhase::FetchAfterRecall { .. } => Err(FsError::NeedAlloc),
            ReclaimPhase::Synced { hard_done } => {
                if !hard_done && cur_free <= hard_mark {
                    self.alloc.with_mgr_mut(|m| {
                        m.reclaim
                            .insert(slot_key, ReclaimPhase::RecallPeers { hard: true });
                    });
                    return Err(FsError::NeedAlloc);
                }
                Ok(())
            }
        }
    }

    /// Pick starting region index for `u`, spreading across this node's own
    /// regions when `self.alloc_seed != 0` (GPFS concurrent allocation spread).
    #[inline]
    fn spread_region_start(&self, u: Use, nr: usize) -> usize {
        let seed = self
            .alloc_seed
            .wrapping_add(u64::from(self.op.as_deref().map_or(0, |o| o.retries)));
        if seed != 0 && nr > 1 {
            let n_nodes = self.alloc.n_nodes.max(1) as usize;
            let own = nr.div_ceil(n_nodes).max(1);
            if own > 1 {
                return (seed as usize) % own;
            }
        }
        self.alloc.next_region_for(u)
    }

    pub fn alloc_for(&mut self, u: Use) -> Result<DiskAddr, FsError> {
        self.alloc_run_for(u, 1)
    }

    #[inline(never)]
    pub fn alloc_run_for(&mut self, u: Use, count: u64) -> Result<DiskAddr, FsError> {
        if count == 0 {
            return Err(FsError::Inval);
        }
        let peers = u64::from(self.alloc.n_nodes.saturating_sub(1));
        if !self.freeing {
            let need = RESERVE_BLOCKS.saturating_add(count.saturating_sub(1));
            let free0 = self.alloc.free_estimate().saturating_sub(self.tx.allocated);
            let low = need.saturating_add(peers * 64);
            self.reclaim_pool(u16::MAX, None, free0, low, need)?;
            let free = self.alloc.free_estimate().saturating_sub(self.tx.allocated);
            if free <= need {
                if matches!(u, Use::Data(_)) {
                    self.data_nospace = true;
                }
                return Err(FsError::NoSpace);
            }
        }
        if let Use::Data(pool) = u
            && !self.freeing
        {
            let reserved = self.alloc.others_dirty_estimate();
            if reserved > 0 {
                let pneed = reserved.saturating_add(count.saturating_sub(1));
                let pfree0 = self.pool_data_free_estimate(pool);
                self.reclaim_pool(
                    pool,
                    Some(pool),
                    pfree0,
                    pneed.saturating_add(peers * 64),
                    pneed,
                )?;
                if self.pool_data_free_estimate(pool) <= pneed {
                    self.data_nospace = true;
                    return Err(FsError::NoSpace);
                }
            }
        }
        if u == Use::Data(0) && !self.freeing {
            let rsv = self.pool0_meta_reserve();
            let need = rsv.saturating_add(count.saturating_sub(1));
            let margin = (peers * 128).min(rsv.saturating_mul(2));
            let mfree0 = self.pool0_meta_free_estimate();
            self.reclaim_pool(0, Some(0), mfree0, need.saturating_add(margin), need)?;
            if self.pool0_meta_free_estimate() <= need {
                self.data_nospace = true;
                return Err(FsError::NoSpace);
            }
        }
        let nr = self.alloc.regions_len();
        let down = self.alloc.down_snapshot();
        let disks: Vec<u32> = self
            .geo
            .disks
            .iter()
            .filter(|d| d.takes(u) && !down.contains(&d.index))
            .map(|d| d.index)
            .collect();
        let nd = disks.len();
        let mut skipped = false;
        for pass in 0..2 {
            if pass == 1 && !skipped {
                break;
            }
            let base_ri = self.spread_region_start(u, nr);
            for i in 0..nr {
                let ri = (base_ri + i) % nr;
                let r = self.alloc.region_at(ri).ok_or(FsError::Corrupt)?;
                let base_di = self.alloc.region_next_disk(r);
                for j in 0..nd {
                    let di = (base_di + j) % nd;
                    let disk = *disks.get(di).ok_or(FsError::Corrupt)?;
                    let full = self.known_full(r, disk);
                    skipped |= full;
                    if full != (pass == 1) {
                        continue;
                    }
                    if let Some(b) = self.alloc_run_in(r, disk, count)? {
                        if self.op.is_some() {
                            self.tx.x().hints().disk_rotors.push((r, (di + 1) % nd));
                        } else {
                            if self.alloc_seed == 0 {
                                self.alloc.set_next_region_for(u, ri);
                            }
                            self.alloc.set_region_next_disk(r, (di + 1) % nd);
                        }
                        return Ok(self.geo.block_addr(disk, b));
                    }
                }
            }
        }
        if matches!(u, Use::Data(_)) && !self.freeing {
            self.data_nospace = true;
        }
        Err(FsError::NoSpace)
    }

    fn known_full(&self, r: u32, disk: u32) -> bool {
        if !self.alloc.with_mgr(|m| m.known_full(disk, r)) {
            return false;
        }
        let Ok(d) = self.geo.disk(disk) else {
            return false;
        };
        let key = tess_proto::types::TokenKey::AllocRegion {
            pool: d.pool,
            region: r,
        };
        !self.locks.is_enabled() || !self.locks.covers(&key, tess_proto::types::Mode::Xw)
    }

    pub fn alloc_ptr(&mut self, u: Use, n: u8) -> Result<BlockPtr, FsError> {
        let first = self.alloc_for(u)?;
        let mut addrs: Vec<DiskAddr> = alloc::vec![first];
        while addrs.len() < usize::from(n).min(tess_format::MAX_REPL) {
            let used: Vec<u32> = addrs
                .iter()
                .filter_map(|a| self.geo.disk(a.disk).ok().map(|d| d.fg))
                .collect();
            let last = addrs.last().map_or(0, |a| a.disk);
            let mut cand: Vec<u32> = self
                .geo
                .disks
                .iter()
                .filter(|d| d.takes(u) && !self.alloc.is_down(d.index) && !used.contains(&d.fg))
                .map(|d| d.index)
                .collect();
            let at = cand.iter().position(|d| *d > last).unwrap_or(0);
            cand.rotate_left(at);
            let mut got = None;
            for d in cand {
                match self.alloc_on(u, d) {
                    Ok(a) => {
                        got = Some(a);
                        break;
                    }
                    Err(FsError::NoSpace) => {}
                    Err(e) => return Err(e),
                }
            }
            match got {
                Some(a) => addrs.push(a),
                None => break,
            }
        }
        Ok(super::copies_ptr(self.geo, &addrs))
    }

    pub fn alloc_meta_ptr(&mut self) -> Result<BlockPtr, FsError> {
        let n = self.geo.repl_meta;
        self.alloc_ptr(Use::Meta, n)
    }

    pub fn alloc_log_ptr(&mut self) -> Result<BlockPtr, FsError> {
        let n = self.geo.log_copies.max(1);
        self.alloc_ptr(Use::Meta, n)
    }

    pub fn data_copies(&self, d: &tess_format::inode::DiskInode) -> u8 {
        let n = if d.repl_data == 0 {
            self.geo.repl_data
        } else {
            d.repl_data
        };
        n.clamp(1, self.geo.max_repl_data.max(1))
    }

    pub fn alloc_on(&mut self, u: Use, disk: u32) -> Result<DiskAddr, FsError> {
        self.alloc_on_rec(u, disk, false)
    }

    pub fn alloc_on_rec(&mut self, u: Use, disk: u32, rec: bool) -> Result<DiskAddr, FsError> {
        self.alloc_run_on_rec(u, disk, 1, rec)
    }

    #[inline(never)]
    pub fn alloc_run_on_rec(
        &mut self,
        u: Use,
        disk: u32,
        count: u64,
        rec: bool,
    ) -> Result<DiskAddr, FsError> {
        if count == 0 {
            return Err(FsError::Inval);
        }
        let down = if rec {
            self.alloc.is_down_not_recovering(disk)
        } else {
            self.alloc.is_down(disk)
        };
        if !self.geo.disk(disk)?.takes(u) || down {
            return Err(FsError::Inval);
        }
        let nr = self.alloc.regions_len();
        let mut skipped = false;
        for pass in 0..2 {
            if pass == 1 && !skipped {
                break;
            }
            let base_ri = self.spread_region_start(u, nr);
            for i in 0..nr {
                let ri = (base_ri + i) % nr;
                let r = self.alloc.region_at(ri).ok_or(FsError::Corrupt)?;
                let full = self.known_full(r, disk);
                skipped |= full;
                if full != (pass == 1) {
                    continue;
                }
                if let Some(b) = self.alloc_run_in(r, disk, count)? {
                    return Ok(self.geo.block_addr(disk, b));
                }
            }
        }
        Err(FsError::NoSpace)
    }

    fn alloc_run_in(&mut self, r: u32, disk: u32, count: u64) -> Result<Option<u64>, FsError> {
        let d = *self.geo.disk(disk)?;
        let (first, end) = self.geo.region_blocks(&d, r);
        let cap = self.geo.seg_capacity();
        let hint = self.alloc.region_hint(r, disk, first);
        let mut seen = Vec::new();
        for (lo, hi) in [(hint.max(first), end), (first, hint.min(end))] {
            let mut k = (lo - first) / cap;
            while first + k * cap < hi {
                let seg_first = first + k * cap;
                let (a, exp) = self.segment(r, disk, k)?;
                let loc = self.unit(&a)?;
                self.lock(self.block_key(&exp), tess_proto::types::Mode::Ro, loc)?;
                self.verify(loc, &exp)?;
                let bs = self.geo.block_size();
                let alloc_ref = self.alloc;
                let raw = self
                    .tx
                    .read_in(self.cache, self.op.as_deref_mut(), loc, bs)?;
                let pl = raw
                    .get(tess_format::block::payload_range(bs)?)
                    .ok_or(FsError::Corrupt)?;
                let seg = SegmentRef::new(pl)?;
                seen.push((k, seg.free_full()));
                let n = u64::from(seg.info().n_blocks);
                let start = lo.saturating_sub(seg_first);
                let stop = (hi - seg_first).min(n);
                let found = if count == 1 {
                    (start..stop).find(|b| {
                        seg.block_bits(*b as u32)
                            .is_some_and(|bits| bits.iter().all(|x| *x == 0))
                            && !alloc_ref.is_quarantined(disk, seg_first + b)
                    })
                } else if u64::from(seg.free_full()) < count || stop.saturating_sub(start) < count {
                    None
                } else {
                    let mut run_start = start;
                    let mut run_len = 0u64;
                    let mut hit = None;
                    for b in start..stop {
                        let free_b = seg
                            .block_bits(b as u32)
                            .is_some_and(|bits| bits.iter().all(|x| *x == 0))
                            && !alloc_ref.is_quarantined(disk, seg_first + b);
                        if free_b {
                            if run_len == 0 {
                                run_start = b;
                            }
                            run_len += 1;
                            if run_len >= count {
                                hit = Some(run_start);
                                break;
                            }
                        } else {
                            run_len = 0;
                        }
                    }
                    hit
                };
                if let Some(b) = found {
                    let s = self.geo.subs_per_block();
                    let ff = self.block_mut(&a, &exp, |pl| {
                        let mut g = Segment::new(pl)?;
                        for j in 0..count {
                            g.set_range((b + j) as u32, 0, s, true, false)?;
                        }
                        Ok(g.as_ref().free_full())
                    })?;
                    self.seg_changed(&d, r, k, ff);
                    let next_hint = seg_first + b + count;
                    if self.op.is_some() {
                        self.tx.x().hints().block_hints.push((r, disk, next_hint));
                    } else {
                        self.alloc.set_region_hint(r, disk, next_hint);
                    }
                    self.tx.allocated += count;
                    for _ in 0..count {
                        self.tx.x().allocated_disks.push(disk);
                    }
                    return Ok(Some(seg_first + b));
                }
                k += 1;
            }
        }
        let spr = self.geo.segs_per_region(&d);
        if !seen.is_empty() {
            self.alloc.with_mgr_mut(|m| {
                for (k, free) in seen {
                    if let Ok(seg) = u32::try_from(u64::from(r) * spr + k) {
                        m.segs.insert((disk, seg), free);
                    }
                }
            });
        }
        Ok(None)
    }

    #[inline(never)]
    pub fn alloc_sub_for(&mut self, u: Use, nsub: u16) -> Result<DiskAddr, FsError> {
        let s = self.geo.subs_per_block();
        if nsub == 0 {
            return Err(FsError::Inval);
        }
        if u32::from(nsub) > s {
            if !u32::from(nsub).is_multiple_of(s) || nsub > self.geo.data_block_sys_subs() {
                return Err(FsError::Inval);
            }
            return self.alloc_run_for(u, u64::from(nsub) / u64::from(s));
        }
        if u32::from(nsub) == s {
            return self.alloc_for(u);
        }
        let peers = u64::from(self.alloc.n_nodes.saturating_sub(1));
        if !self.freeing {
            let free0 = self.alloc.free_estimate().saturating_sub(self.tx.allocated);
            let low = RESERVE_BLOCKS.saturating_add(peers * 64);
            self.reclaim_pool(u16::MAX, None, free0, low, RESERVE_BLOCKS)?;
            let free = self.alloc.free_estimate().saturating_sub(self.tx.allocated);
            if free <= RESERVE_BLOCKS {
                if matches!(u, Use::Data(_)) {
                    self.data_nospace = true;
                }
                return Err(FsError::NoSpace);
            }
        }
        if let Use::Data(pool) = u
            && !self.freeing
        {
            let reserved = self.alloc.others_dirty_estimate();
            if reserved > 0 {
                let pfree0 = self.pool_data_free_estimate(pool);
                self.reclaim_pool(
                    pool,
                    Some(pool),
                    pfree0,
                    reserved.saturating_add(peers * 64),
                    reserved,
                )?;
                if self.pool_data_free_estimate(pool) <= reserved {
                    self.data_nospace = true;
                    return Err(FsError::NoSpace);
                }
            }
        }
        if u == Use::Data(0) && !self.freeing {
            let rsv = self.pool0_meta_reserve();
            let margin = (peers * 128).min(rsv.saturating_mul(2));
            let mfree0 = self.pool0_meta_free_estimate();
            self.reclaim_pool(0, Some(0), mfree0, rsv.saturating_add(margin), rsv)?;
            if self.pool0_meta_free_estimate() <= rsv {
                self.data_nospace = true;
                return Err(FsError::NoSpace);
            }
        }
        let nr = self.alloc.regions_len();
        let down = self.alloc.down_snapshot();
        let disks: Vec<u32> = self
            .geo
            .disks
            .iter()
            .filter(|d| d.takes(u) && !down.contains(&d.index))
            .map(|d| d.index)
            .collect();
        let nd = disks.len();
        let mut skipped = false;
        for pass in 0..2 {
            if pass == 1 && !skipped {
                break;
            }
            let base_ri = self.spread_region_start(u, nr);
            for i in 0..nr {
                let ri = (base_ri + i) % nr;
                let r = self.alloc.region_at(ri).ok_or(FsError::Corrupt)?;
                let base_di = self.alloc.region_next_disk(r);
                for j in 0..nd {
                    let di = (base_di + j) % nd;
                    let disk = *disks.get(di).ok_or(FsError::Corrupt)?;
                    let full = self.known_full(r, disk);
                    skipped |= full;
                    if full != (pass == 1) {
                        continue;
                    }
                    if let Some(addr) = self.alloc_sub_in(r, disk, nsub)? {
                        if self.op.is_some() {
                            self.tx.x().hints().disk_rotors.push((r, (di + 1) % nd));
                        } else {
                            if self.alloc_seed == 0 {
                                self.alloc.set_next_region_for(u, ri);
                            }
                            self.alloc.set_region_next_disk(r, (di + 1) % nd);
                        }
                        return Ok(addr);
                    }
                }
            }
        }
        if matches!(u, Use::Data(_)) && !self.freeing {
            self.data_nospace = true;
        }
        Err(FsError::NoSpace)
    }

    #[inline(never)]
    pub fn alloc_sub_on_rec(
        &mut self,
        u: Use,
        disk: u32,
        nsub: u16,
        rec: bool,
    ) -> Result<DiskAddr, FsError> {
        let s = self.geo.subs_per_block();
        if nsub == 0 {
            return Err(FsError::Inval);
        }
        if u32::from(nsub) > s {
            if !u32::from(nsub).is_multiple_of(s) || nsub > self.geo.data_block_sys_subs() {
                return Err(FsError::Inval);
            }
            return self.alloc_run_on_rec(u, disk, u64::from(nsub) / u64::from(s), rec);
        }
        if u32::from(nsub) == s {
            return self.alloc_on_rec(u, disk, rec);
        }
        let down = if rec {
            self.alloc.is_down_not_recovering(disk)
        } else {
            self.alloc.is_down(disk)
        };
        if !self.geo.disk(disk)?.takes(u) || down {
            return Err(FsError::Inval);
        }
        let nr = self.alloc.regions_len();
        let mut skipped = false;
        for pass in 0..2 {
            if pass == 1 && !skipped {
                break;
            }
            let base_ri = self.spread_region_start(u, nr);
            for i in 0..nr {
                let ri = (base_ri + i) % nr;
                let r = self.alloc.region_at(ri).ok_or(FsError::Corrupt)?;
                let full = self.known_full(r, disk);
                skipped |= full;
                if full != (pass == 1) {
                    continue;
                }
                if let Some(addr) = self.alloc_sub_in(r, disk, nsub)? {
                    return Ok(addr);
                }
            }
        }
        Err(FsError::NoSpace)
    }

    #[inline(never)]
    pub fn alloc_sub_ptr(&mut self, u: Use, n: u8, nsub: u16) -> Result<BlockPtr, FsError> {
        if u32::from(nsub) == self.geo.subs_per_block() {
            return self.alloc_ptr(u, n);
        }
        let first = self.alloc_sub_for(u, nsub)?;
        let mut addrs: Vec<DiskAddr> = alloc::vec![first];
        while addrs.len() < usize::from(n).min(tess_format::MAX_REPL) {
            let used: Vec<u32> = addrs
                .iter()
                .filter_map(|a| self.geo.disk(a.disk).ok().map(|d| d.fg))
                .collect();
            let last = addrs.last().map_or(0, |a| a.disk);
            let mut cand: Vec<u32> = self
                .geo
                .disks
                .iter()
                .filter(|d| d.takes(u) && !self.alloc.is_down(d.index) && !used.contains(&d.fg))
                .map(|d| d.index)
                .collect();
            let at = cand.iter().position(|d| *d > last).unwrap_or(0);
            cand.rotate_left(at);
            let mut got = None;
            for d in cand {
                match self.alloc_sub_on_rec(u, d, nsub, false) {
                    Ok(a) => {
                        got = Some(a);
                        break;
                    }
                    Err(FsError::NoSpace) => {}
                    Err(e) => return Err(e),
                }
            }
            match got {
                Some(a) => addrs.push(a),
                None => break,
            }
        }
        Ok(super::copies_sub_ptr(self.geo, &addrs, nsub))
    }

    #[inline(never)]
    fn alloc_sub_in(&mut self, r: u32, disk: u32, nsub: u16) -> Result<Option<DiskAddr>, FsError> {
        let d = *self.geo.disk(disk)?;
        let (first, end) = self.geo.region_blocks(&d, r);
        if first >= end {
            return Ok(None);
        }
        let cap = self.geo.seg_capacity();
        let s = self.geo.subs_per_block();
        let shint = self.alloc.region_sub_hint(r, disk, first);
        let bs = self.geo.block_size();
        for (lo, hi) in [(shint.max(first), end), (first, shint.min(end))] {
            if lo >= hi {
                continue;
            }
            let mut k = (lo - first) / cap;
            while first + k * cap < hi {
                let seg_first = first + k * cap;
                let (a, exp) = self.segment(r, disk, k)?;
                let loc = self.unit(&a)?;
                self.lock(self.block_key(&exp), tess_proto::types::Mode::Ro, loc)?;
                self.verify(loc, &exp)?;
                let alloc_ref = self.alloc;
                let raw = self
                    .tx
                    .read_in(self.cache, self.op.as_deref_mut(), loc, bs)?;
                let pl = raw
                    .get(tess_format::block::payload_range(bs)?)
                    .ok_or(FsError::Corrupt)?;
                let seg = SegmentRef::new(pl)?;
                let n = u64::from(seg.info().n_blocks);
                let start = lo.saturating_sub(seg_first);
                let stop = (hi - seg_first).min(n);
                let mut chosen = None;
                for b in start..stop {
                    let Some(bits) = seg.block_bits(b as u32) else {
                        continue;
                    };
                    let used_ones: u32 = bits.iter().map(|x| x.count_ones()).sum();
                    if used_ones == 0 || used_ones + u32::from(nsub) > s {
                        continue;
                    }
                    let qmask = alloc_ref.quarantine_mask(disk, seg_first + b);
                    if let Some(sub_off) = best_fit_sub_run(bits, qmask, s, nsub) {
                        chosen = Some((b, sub_off));
                        break;
                    }
                }
                if let Some((b, sub_off)) = chosen {
                    let ff = self.block_mut(&a, &exp, |pl| {
                        let mut g = Segment::new(pl)?;
                        g.set_range(b as u32, sub_off, u32::from(nsub), true, false)?;
                        Ok(g.as_ref().free_full())
                    })?;
                    self.seg_changed(&d, r, k, ff);
                    if self.op.is_some() {
                        self.tx.x().hints().sub_hints.push((r, disk, seg_first + b));
                    } else {
                        self.alloc.set_region_sub_hint(r, disk, seg_first + b);
                    }
                    return Ok(Some(self.geo.sub_addr(disk, seg_first + b, sub_off)));
                }
                k += 1;
            }
        }
        let hint = self.alloc.region_hint(r, disk, first);
        let mut seen = Vec::new();
        for (lo, hi) in [(hint.max(first), end), (first, hint.min(end))] {
            if lo >= hi {
                continue;
            }
            let mut k = (lo - first) / cap;
            while first + k * cap < hi {
                let seg_first = first + k * cap;
                let (a, exp) = self.segment(r, disk, k)?;
                let loc = self.unit(&a)?;
                self.lock(self.block_key(&exp), tess_proto::types::Mode::Ro, loc)?;
                self.verify(loc, &exp)?;
                let alloc_ref = self.alloc;
                let raw = self
                    .tx
                    .read_in(self.cache, self.op.as_deref_mut(), loc, bs)?;
                let pl = raw
                    .get(tess_format::block::payload_range(bs)?)
                    .ok_or(FsError::Corrupt)?;
                let seg = SegmentRef::new(pl)?;
                seen.push((k, seg.free_full()));
                let n = u64::from(seg.info().n_blocks);
                let start = lo.saturating_sub(seg_first);
                let stop = (hi - seg_first).min(n);
                let found = (start..stop).find(|b| {
                    seg.block_bits(*b as u32)
                        .is_some_and(|bits| bits.iter().all(|x| *x == 0))
                        && alloc_ref.quarantine_mask(disk, seg_first + b) == 0
                });
                if let Some(b) = found {
                    let ff = self.block_mut(&a, &exp, |pl| {
                        let mut g = Segment::new(pl)?;
                        g.set_range(b as u32, 0, u32::from(nsub), true, false)?;
                        Ok(g.as_ref().free_full())
                    })?;
                    self.seg_changed(&d, r, k, ff);
                    if self.op.is_some() {
                        let h = self.tx.x().hints();
                        h.block_hints.push((r, disk, seg_first + b + 1));
                        h.sub_hints.push((r, disk, seg_first + b));
                    } else {
                        self.alloc.set_region_hint(r, disk, seg_first + b + 1);
                        self.alloc.set_region_sub_hint(r, disk, seg_first + b);
                    }
                    self.tx.allocated += 1;
                    self.tx.x().allocated_disks.push(disk);
                    return Ok(Some(self.geo.sub_addr(disk, seg_first + b, 0)));
                }
                k += 1;
            }
        }
        let spr = self.geo.segs_per_region(&d);
        if !seen.is_empty() {
            self.alloc.with_mgr_mut(|m| {
                for (k, free) in seen {
                    if let Ok(seg) = u32::try_from(u64::from(r) * spr + k) {
                        m.segs.insert((disk, seg), free);
                    }
                }
            });
        }
        Ok(None)
    }

    #[inline(never)]
    pub fn try_grow_sub_in_place(
        &mut self,
        a: DiskAddr,
        old_nsub: u16,
        new_nsub: u16,
    ) -> Result<bool, FsError> {
        if new_nsub <= old_nsub {
            return Ok(true);
        }
        let s = self.geo.subs_per_block();
        if u32::from(new_nsub) > s || u32::from(old_nsub) > s {
            return Ok(false);
        }
        let Ok((block, sub_off)) = self.geo.addr_sub(a, old_nsub) else {
            return Ok(false);
        };
        if sub_off + u32::from(new_nsub) > s {
            return Ok(false);
        }
        let d = *self.geo.disk(a.disk)?;
        if self.alloc.is_down(a.disk) {
            return Ok(false);
        }
        let r = self.geo.block_region(&d, block)?;
        let (first, _) = self.geo.region_blocks(&d, r);
        let cap = self.geo.seg_capacity();
        let rel = block - first;
        let k = rel / cap;
        let b = (rel % cap) as u32;
        let (sa, exp) = self.segment(r, a.disk, k)?;
        let bs = self.geo.block_size();
        let loc = self.unit(&sa)?;
        self.lock(self.block_key(&exp), tess_proto::types::Mode::Ro, loc)?;
        self.verify(loc, &exp)?;
        let qmask = self.alloc.quarantine_mask(a.disk, block);
        {
            let raw = self
                .tx
                .read_in(self.cache, self.op.as_deref_mut(), loc, bs)?;
            let pl = raw
                .get(tess_format::block::payload_range(bs)?)
                .ok_or(FsError::Corrupt)?;
            let seg = SegmentRef::new(pl)?;
            for i in (sub_off + u32::from(old_nsub))..(sub_off + u32::from(new_nsub)) {
                if seg.is_used(b, i) || (i < 32 && (qmask >> i) & 1 != 0) || (s > 32 && qmask != 0)
                {
                    return Ok(false);
                }
            }
        }
        let delta = u32::from(new_nsub - old_nsub);
        let ff = self.block_mut(&sa, &exp, |pl| {
            let mut g = Segment::new(pl)?;
            g.set_range(b, sub_off + u32::from(old_nsub), delta, true, false)?;
            Ok(g.as_ref().free_full())
        })?;
        self.seg_changed(&d, r, k, ff);
        Ok(true)
    }

    pub fn free_subblocks(&mut self, a: DiskAddr, nsub: u16) -> Result<(), FsError> {
        self.free_subblocks_inner(a, nsub, false)
    }

    /// Idempotent [`Self::free_subblocks`] for move-intent crash recovery (§7.9).
    pub fn free_subblocks_idempotent(&mut self, a: DiskAddr, nsub: u16) -> Result<(), FsError> {
        self.free_subblocks_inner(a, nsub, true)
    }

    fn free_subblocks_inner(
        &mut self,
        a: DiskAddr,
        nsub: u16,
        idempotent: bool,
    ) -> Result<(), FsError> {
        let d = *self.geo.disk(a.disk)?;
        let (block, sub_off, n_blocks) = self.geo.addr_span(a, nsub)?;
        let cap = self.geo.seg_capacity();
        let s = self.geo.subs_per_block();
        if n_blocks == 1 {
            let r = self.geo.block_region(&d, block)?;
            let (first, _) = self.geo.region_blocks(&d, r);
            let rel = block - first;
            let (sa, exp) = self.segment(r, a.disk, rel / cap)?;
            let b = (rel % cap) as u32;
            let (ff, whole) = self.block_mut(&sa, &exp, |pl| {
                let mut g = Segment::new(pl)?;
                g.set_range(b, sub_off, u32::from(nsub), false, idempotent)?;
                let sr = g.as_ref();
                let now_empty = sr
                    .block_bits(b)
                    .is_some_and(|bits| bits.iter().all(|x| *x == 0));
                Ok((sr.free_full(), now_empty))
            })?;
            self.seg_changed(&d, r, rel / cap, ff);
            let mask = subblock_mask(sub_off, nsub, s);
            self.tx.freed.push(super::cache::FreedSpan {
                disk: a.disk,
                block,
                mask,
                whole,
            });
            return Ok(());
        }
        let mut cur = block;
        let end_blk = block + n_blocks;
        while cur < end_blk {
            let r = self.geo.block_region(&d, cur)?;
            let (first, reg_end) = self.geo.region_blocks(&d, r);
            let rel = cur - first;
            let seg_k = rel / cap;
            let seg_end = (first + (seg_k + 1) * cap).min(reg_end).min(end_blk);
            let run = seg_end - cur;
            let b0 = (rel % cap) as u32;
            let (sa, exp) = self.segment(r, a.disk, seg_k)?;
            let ff = self.block_mut(&sa, &exp, |pl| {
                let mut g = Segment::new(pl)?;
                for j in 0..run {
                    g.set_range(b0 + j as u32, 0, s, false, idempotent)?;
                }
                Ok(g.as_ref().free_full())
            })?;
            self.seg_changed(&d, r, seg_k, ff);
            for j in 0..run {
                self.tx.freed.push(super::cache::FreedSpan {
                    disk: a.disk,
                    block: cur + j,
                    mask: u32::MAX,
                    whole: true,
                });
            }
            cur = seg_end;
        }
        Ok(())
    }

    pub fn free_block(&mut self, a: DiskAddr) -> Result<(), FsError> {
        let s = self.geo.subs_per_block() as u16;
        self.free_subblocks(a, s)
    }

    fn ino_map(&mut self, r: u32) -> Result<(BlockPtr, tess_format::block::Expect), FsError> {
        if self.view.is_none()
            && let Some((a, g)) = self.cache.inomap_get(r)
        {
            return Ok((
                a,
                self.expect(BlockType::InoAlloc, sysino::INO_ALLOC, g, u64::from(r)),
            ));
        }
        let a = self
            .bmap(sysino::INO_ALLOC, u64::from(r), Create::No)?
            .ok_or(FsError::Corrupt)?
            .ptr;
        let g = self.sys_gen(sysino::INO_ALLOC)?;
        if self.view.is_none() {
            self.cache.inomap_insert(r, a, g);
        }
        Ok((
            a,
            self.expect(BlockType::InoAlloc, sysino::INO_ALLOC, g, u64::from(r)),
        ))
    }

    /// Next `n` free inodes for token prefetch, preferring `target_unit`'s own
    /// allocation region starting at `target_unit` so multi-region create
    /// spreading (§11.10) still batches `InodeRec`/`Open`/`InodeObj`/`Range` keys.
    pub fn next_inodes_near(
        &mut self,
        n: usize,
        for_slot: Option<u16>,
        target_unit: Option<u64>,
    ) -> Vec<u64> {
        let mut out = Vec::new();
        let per_unit = self.ino_per_unit();
        if let Some(unit) = target_unit {
            let start_ino = unit.saturating_mul(per_unit);
            if let Ok(r) = self.geo.ino_region(start_ino)
                && let Ok((a, exp)) = self.ino_map(r)
                && let Ok(loc) = self.loc(a.addr[0])
                && self.cache.contains(loc)
                && let Ok(pl) = self.block(&a, &exp)
                && let Ok(map) = InoMapRef::open(pl)
            {
                let mut from = start_ino.saturating_add(per_unit);
                while out.len() < n {
                    match free_unit(&map, from, per_unit) {
                        Some(u) => {
                            out.extend((u..u + per_unit).take(n - out.len()));
                            from = u + per_unit;
                        }
                        None => break,
                    }
                }
                if !out.is_empty() {
                    return out;
                }
            }
        }
        let pos = for_slot.map_or(self.alloc.node_pos, u32::from);
        let regions = if pos == self.alloc.node_pos {
            self.alloc.ino_regions().to_vec()
        } else {
            region_order(self.geo.n_ino_regions, pos, self.alloc.n_nodes)
        };
        for r in regions {
            let Ok((a, exp)) = self.ino_map(r) else { break };
            let Ok(loc) = self.loc(a.addr[0]) else { break };
            if !self.cache.contains(loc) {
                break;
            }
            let (_, hint) = self.ino_cursor(r);
            let rest = self.alloc.ino_unit_get(r);
            let Ok(pl) = self.block(&a, &exp) else { break };
            let Ok(map) = InoMapRef::open(pl) else { break };
            if let Some(ino) = rest
                && !ino.is_multiple_of(per_unit)
                && map.state(ino) == Some(InoState::Free)
            {
                out.push(ino);
            }
            let mut from = hint;
            while out.len() < n {
                match free_unit(&map, from, per_unit) {
                    Some(u) => {
                        out.extend((u..u + per_unit).take(n - out.len()));
                        from = u + per_unit;
                    }
                    None => break,
                }
            }
            if !out.is_empty() {
                break;
            }
        }
        out
    }

    fn ino_per_unit(&self) -> u64 {
        (self.geo.sub_size() / self.geo.inode_size as u64).max(1)
    }

    pub(super) fn ino_cursor(&self, r: u32) -> (u64, u64) {
        let per_unit = self.ino_per_unit();
        let first_user = sysino::FIRST_USER.div_ceil(per_unit) * per_unit;
        let base = (u64::from(r) * u64::from(INOS_PER_REGION)).max(first_user);
        let hint = self.alloc.ino_hint_get(r).unwrap_or(base).max(base);
        (base, hint)
    }

    pub(super) fn claim_ino(
        &mut self,
        r: u32,
        a: &BlockPtr,
        exp: &tess_format::block::Expect,
        ino: u64,
        hint: u64,
    ) -> Result<u64, FsError> {
        let per_unit = self.ino_per_unit();
        let used = self.block_mut(a, exp, |pl| {
            let mut m = InoMap::new(pl)?;
            m.set(ino, InoState::Used)?;
            Ok(m.as_ref().n_used())
        })?;
        let x = self.tx.x();
        x.ino_used.push((r, used));
        x.ino_delta += 1;
        let next_unit = (ino / per_unit + 1) * per_unit;
        if self.op.is_some() {
            let h = self.tx.x().hints();
            if next_unit > hint {
                h.ino_hints.push((r, next_unit));
            }
            h.ino_units.push((r, ino + 1));
        } else {
            if next_unit > hint {
                self.alloc.ino_hint_set(r, next_unit);
            }
            self.alloc.ino_unit_set(r, ino + 1);
        }
        Ok(ino)
    }

    #[inline(never)]
    pub(super) fn alloc_ino_in_mapped(
        &mut self,
        for_slot: Option<u16>,
    ) -> Result<Option<u64>, FsError> {
        let ipb = self.geo.inodes_per_block();
        let per_unit = self.ino_per_unit();
        let pos = for_slot.map_or(self.alloc.node_pos, u32::from);
        let regions = if pos == self.alloc.node_pos {
            self.alloc.ino_regions().to_vec()
        } else {
            region_order(self.geo.n_ino_regions, pos, self.alloc.n_nodes)
        };
        for &r in &regions {
            if let Some(rest_ino) = self
                .alloc
                .ino_unit_get(r)
                .filter(|i| !i.is_multiple_of(per_unit))
            {
                let lb = rest_ino / ipb;
                if lb == 0 || self.bmap(sysino::INODE_FILE, lb, Create::No)?.is_some() {
                    let (a, exp) = self.ino_map(r)?;
                    let (_, hint) = self.ino_cursor(r);
                    let map = InoMapRef::open(self.block(&a, &exp)?)?;
                    if map.state(rest_ino) == Some(InoState::Free) {
                        return self.claim_ino(r, &a, &exp, rest_ino, hint).map(Some);
                    }
                }
            }
        }
        for whole in [true, false] {
            for &r in &regions {
                let (base, hint) = self.ino_cursor(r);
                let reg_end = (u64::from(r) + 1) * u64::from(INOS_PER_REGION);
                if base >= reg_end {
                    continue;
                }
                let lb_base = base / ipb;
                let lb_end = reg_end.div_ceil(ipb);
                let has_mapped = if lb_base == 0 {
                    true
                } else {
                    self.next_mapped(sysino::INODE_FILE, lb_base)?
                        .is_some_and(|(l, ..)| l < lb_end)
                };
                if !has_mapped {
                    continue;
                }
                let (a, exp) = self.ino_map(r)?;
                let full = {
                    let map = InoMapRef::open(self.block(&a, &exp)?)?;
                    map.n_used() >= map.n_inodes()
                };
                if full {
                    continue;
                }
                for (span_lo, span_hi) in [(hint.max(base), reg_end), (base, hint.min(reg_end))] {
                    if span_lo >= span_hi {
                        continue;
                    }
                    let mut lb = span_lo / ipb;
                    let span_lb_end = span_hi.div_ceil(ipb);
                    while lb < span_lb_end {
                        if lb > 0 {
                            match self.next_mapped(sysino::INODE_FILE, lb)? {
                                Some((m, ..)) if m < span_lb_end => lb = m,
                                _ => break,
                            }
                        }
                        let blk_lo = (lb * ipb).max(span_lo);
                        let blk_hi = ((lb + 1) * ipb).min(span_hi);
                        let found = {
                            let map = InoMapRef::open(self.block(&a, &exp)?)?;
                            if whole {
                                free_unit_in(&map, blk_lo, blk_hi, per_unit)
                            } else {
                                map.find_free(blk_lo).filter(|&i| i < blk_hi)
                            }
                        };
                        if let Some(ino) = found {
                            return self.claim_ino(r, &a, &exp, ino, hint).map(Some);
                        }
                        lb += 1;
                    }
                }
            }
        }
        Ok(None)
    }

    /// Find a free inode in the node's preferred regions without mutating the
    /// transaction or allocation state, returning `(region, block_ptr, expect, ino, hint)`.
    pub(super) fn find_free_ino(
        &mut self,
        for_slot: Option<u16>,
    ) -> Result<(u32, BlockPtr, tess_format::block::Expect, u64, u64), FsError> {
        let per_unit = self.ino_per_unit();
        let pos = for_slot.map_or(self.alloc.node_pos, u32::from);
        let peer_regions = (pos != self.alloc.node_pos)
            .then(|| region_order(self.geo.n_ino_regions, pos, self.alloc.n_nodes));
        let n_reg = peer_regions
            .as_deref()
            .map_or(self.alloc.ino_regions().len(), <[u32]>::len);
        // Spread concurrent creates across this node's own inode regions (GPFS)
        // without allocating, while densely packing each region's active 4-inode unit.
        let (own, shift) = if self.alloc_seed != 0 && n_reg > 1 {
            let n_nodes = self.alloc.n_nodes.max(1);
            let slice = peer_regions.as_deref().unwrap_or(self.alloc.ino_regions());
            let own = slice
                .iter()
                .take_while(|&&r| r % n_nodes == pos % n_nodes)
                .count();
            if own > 1 {
                (own, (self.alloc_seed as usize) % own)
            } else {
                (0, 0)
            }
        } else {
            (0, 0)
        };
        for whole in [true, false] {
            for idx in 0..n_reg {
                let real_idx = if idx < own { (idx + shift) % own } else { idx };
                let Some(&r) = peer_regions
                    .as_deref()
                    .unwrap_or(self.alloc.ino_regions())
                    .get(real_idx)
                else {
                    continue;
                };
                let (a, exp) = self.ino_map(r)?;
                let (base, hint) = self.ino_cursor(r);
                let rest = if whole {
                    self.alloc
                        .ino_unit_get(r)
                        .filter(|i| !i.is_multiple_of(per_unit))
                } else {
                    None
                };
                let map = InoMapRef::open(self.block(&a, &exp)?)?;
                if map.n_used() >= map.n_inodes() {
                    continue;
                }
                let found = if whole {
                    rest.filter(|i| map.state(*i) == Some(InoState::Free))
                        .or_else(|| {
                            free_unit(&map, hint, per_unit)
                                .or_else(|| free_unit(&map, base, per_unit).filter(|i| *i < hint))
                        })
                } else {
                    map.find_free(hint)
                        .or_else(|| map.find_free(base).filter(|i| *i < hint))
                };
                if let Some(ino) = found {
                    return Ok((r, a, exp, ino, hint));
                }
            }
        }
        Err(FsError::NoSpace)
    }

    pub fn alloc_ino(&mut self, for_slot: Option<u16>) -> Result<u64, FsError> {
        if self.pool0_meta_low()
            && let Some(ino) = self.alloc_ino_in_mapped(for_slot)?
        {
            return Ok(ino);
        }
        let (r, a, exp, ino, hint) = self.find_free_ino(for_slot)?;
        self.claim_ino(r, &a, &exp, ino, hint)
    }

    pub fn free_ino(&mut self, ino: u64) -> Result<(), FsError> {
        let r = self.geo.ino_region(ino)?;
        let (a, exp) = self.ino_map(r)?;
        let used = self.block_mut(&a, &exp, |pl| {
            let mut m = InoMap::new(pl)?;
            m.set(ino, InoState::Free)?;
            Ok(m.as_ref().n_used())
        })?;
        let x = self.tx.x();
        x.ino_used.push((r, used));
        x.ino_delta -= 1;
        Ok(())
    }

    pub fn count_free_disks(&mut self, disks: &[u32]) -> Result<u64, FsError> {
        let mut p = {
            let mut gl = self.alloc.global.lock();
            match gl.stats_counting.take() {
                Some((keys, p)) if keys == disks => p,
                _ => Default::default(),
            }
        };
        let budget = self.cache.cap() / 2;
        let mut free = 0;
        let mut need = false;
        let cap = self.geo.seg_capacity();
        for &disk in disks {
            let d = *self.geo.disk(disk)?;
            let spr = self.geo.segs_per_region(&d);
            for r in 0..self.geo.n_regions {
                let (first, end) = self.geo.region_blocks(&d, r);
                let mut k = 0;
                while first + k * cap < end {
                    let seg =
                        u32::try_from(u64::from(r) * spr + k).map_err(|_| FsError::Corrupt)?;
                    let n = match p.segs.get(&(disk, seg)).copied() {
                        Some(n) => Ok(n),
                        None if self.cache.wanted_bytes() >= budget => Err(FsError::Need),
                        None => self.segment(r, disk, k).and_then(|(a, exp)| {
                            let pl = self.block(&a, &exp)?;
                            Ok(SegmentRef::new(pl)?.count_free().0)
                        }),
                    };
                    match n {
                        Ok(n) => {
                            p.segs.insert((disk, seg), n);
                            free += u64::from(n);
                        }
                        Err(FsError::Need) => need = true,
                        Err(e) => return Err(e),
                    }
                    k += 1;
                }
            }
        }
        if need {
            self.alloc.global.lock().stats_counting = Some((disks.to_vec(), p));
            return Err(FsError::Need);
        }
        Ok(free)
    }

    pub fn count_free(&mut self) -> Result<Counted, FsError> {
        let mut p = self.alloc.global.lock().counting.take().unwrap_or_default();
        let budget = self.cache.cap() / 2;
        let mut c = Counted::default();
        let disks: Vec<_> = self
            .geo
            .disks
            .iter()
            .filter(|d| d.status == tess_format::desc::DiskStatus::Ready)
            .copied()
            .collect();
        let mut need = false;
        let cap = self.geo.seg_capacity();
        for r in 0..self.geo.n_regions {
            for d in &disks {
                let (first, end) = self.geo.region_blocks(d, r);
                let spr = self.geo.segs_per_region(d);
                for k in 0..spr {
                    let seg =
                        u32::try_from(u64::from(r) * spr + k).map_err(|_| FsError::Corrupt)?;
                    if first + k * cap >= end {
                        c.segs.push(tess_proto::msg::AllocSeg {
                            disk: d.index,
                            seg,
                            free: 0,
                        });
                        continue;
                    }
                    let counted = p.segs.get(&(d.index, seg)).copied();
                    let n = match counted {
                        Some(n) => Ok(n),
                        None if self.cache.wanted_bytes() >= budget => Err(FsError::Need),
                        None => self.segment(r, d.index, k).and_then(|(a, exp)| {
                            let pl = self.block(&a, &exp)?;
                            Ok(SegmentRef::new(pl)?.count_free().0)
                        }),
                    };
                    match n {
                        Ok(n) => {
                            p.segs.insert((d.index, seg), n);
                            c.free += u64::from(n);
                            c.segs.push(tess_proto::msg::AllocSeg {
                                disk: d.index,
                                seg,
                                free: n,
                            });
                        }
                        Err(FsError::Need) => need = true,
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        for r in 0..self.geo.n_ino_regions {
            let n = match p.inos.get(&r).copied() {
                Some(n) => Ok(n),
                None if self.cache.wanted_bytes() >= budget => Err(FsError::Need),
                None => self.ino_map(r).and_then(|(a, exp)| {
                    let pl = self.block(&a, &exp)?;
                    Ok(InoMapRef::open(pl)?.n_used())
                }),
            };
            match n {
                Ok(n) => {
                    p.inos.insert(r, n);
                    c.inos.push((r, n));
                }
                Err(FsError::Need) => need = true,
                Err(e) => return Err(e),
            }
        }
        if need {
            self.alloc.global.lock().counting = Some(p);
            return Err(FsError::Need);
        }
        Ok(c)
    }

    /// Scan `(pool, region)` starting at `(disk_pos, from_block)` for up to
    /// `max_spans` contiguous spans (at most `max_blocks` 64 KiB blocks total)
    /// of wholly free, unquarantined blocks on `Ready` and `Up` disks (§18.2).
    ///
    /// Returned spans are registered in [`AllocState::trim_busy`] so local
    /// allocations skip them until the caller releases them after discard I/O.
    /// Returns `(spans, next_disk_pos, next_block, more)`.
    pub fn trim_next(
        &mut self,
        pool: u16,
        region: u32,
        disk_pos: u32,
        from_block: u64,
        max_spans: usize,
        max_blocks: u64,
    ) -> Result<(Vec<TrimSpan>, u32, u64, bool), FsError> {
        if max_spans == 0 || max_blocks == 0 {
            return Err(FsError::Inval);
        }
        self.need(
            tess_proto::types::TokenKey::AllocRegion { pool, region },
            tess_proto::types::Mode::Xw,
        )?;
        let down = self.alloc.down_snapshot();
        let disks: Vec<u32> = self
            .geo
            .disks
            .iter()
            .filter(|d| {
                d.pool == pool
                    && d.status == tess_format::desc::DiskStatus::Ready
                    && !down.contains(&d.index)
            })
            .map(|d| d.index)
            .collect();
        let bs = self.geo.block_size();
        let bs64 = bs as u64;
        let cap = self.geo.seg_capacity();
        let mut out: Vec<TrimSpan> = Vec::new();
        let mut total_blocks = 0u64;
        let mut di = disk_pos as usize;
        let mut cur_blk = from_block;

        while di < disks.len() {
            let Some(&disk) = disks.get(di) else {
                break;
            };
            let d = *self.geo.disk(disk)?;
            let (first, end) = self.geo.region_blocks(&d, region);
            let mut blk = if di == disk_pos as usize {
                cur_blk.max(first)
            } else {
                first
            };
            while blk < end {
                let k = (blk - first) / cap;
                let seg_first = first + k * cap;
                let (a, exp) = match self.segment(region, disk, k) {
                    Ok(pair) => pair,
                    Err(FsError::Need) if !out.is_empty() => {
                        let busy: Vec<(u32, u64, u64)> = out
                            .iter()
                            .map(|s| (s.disk, s.start_block, s.start_block + s.n_blocks))
                            .collect();
                        self.alloc.trim_busy_add(&busy);
                        return Ok((out, di as u32, blk, true));
                    }
                    Err(e) => return Err(e),
                };
                let loc = self.unit(&a)?;
                self.lock(self.block_key(&exp), tess_proto::types::Mode::Ro, loc)?;
                let ver_res = self.verify(loc, &exp);
                if let Err(e) = ver_res {
                    if e == FsError::Need && !out.is_empty() {
                        let busy: Vec<(u32, u64, u64)> = out
                            .iter()
                            .map(|s| (s.disk, s.start_block, s.start_block + s.n_blocks))
                            .collect();
                        self.alloc.trim_busy_add(&busy);
                        return Ok((out, di as u32, blk, true));
                    }
                    return Err(e);
                }
                let alloc_ref = self.alloc;
                let raw = match self.tx.read_in(self.cache, self.op.as_deref_mut(), loc, bs) {
                    Ok(raw) => raw,
                    Err(FsError::Need) if !out.is_empty() => {
                        let busy: Vec<(u32, u64, u64)> = out
                            .iter()
                            .map(|s| (s.disk, s.start_block, s.start_block + s.n_blocks))
                            .collect();
                        alloc_ref.trim_busy_add(&busy);
                        return Ok((out, di as u32, blk, true));
                    }
                    Err(e) => return Err(e),
                };
                let pl = raw
                    .get(tess_format::block::payload_range(bs)?)
                    .ok_or(FsError::Corrupt)?;
                let seg = SegmentRef::new(pl)?;
                let seg_n = u64::from(seg.info().n_blocks);
                if seg_n == 0 {
                    blk = (seg_first + cap).min(end);
                    continue;
                }
                let seg_end = (seg_first + seg_n).min(end);
                if seg.free_full() == 0 {
                    blk = seg_end;
                    continue;
                }
                let mut rel = blk - seg_first;
                let rel_end = seg_end - seg_first;
                while rel < rel_end {
                    let abs_b = seg_first + rel;
                    let wholly_free = seg
                        .block_bits(rel as u32)
                        .is_some_and(|bits| bits.iter().all(|&x| x == 0))
                        && !alloc_ref.is_quarantined(disk, abs_b);
                    if !wholly_free {
                        rel += 1;
                        continue;
                    }
                    let mut run_len = 1u64;
                    let room = max_blocks.saturating_sub(total_blocks);
                    while rel + run_len < rel_end && run_len < room {
                        let nb = seg_first + rel + run_len;
                        let ok = seg
                            .block_bits((rel + run_len) as u32)
                            .is_some_and(|bits| bits.iter().all(|&x| x == 0))
                            && !alloc_ref.is_quarantined(disk, nb);
                        if !ok {
                            break;
                        }
                        run_len += 1;
                    }
                    if let Some(last) = out.last_mut()
                        && last.disk == disk
                        && last.start_block + last.n_blocks == abs_b
                    {
                        last.n_blocks += run_len;
                        last.byte_len += run_len * bs64;
                    } else {
                        let byte_off = d
                            .data_start
                            .checked_add(abs_b.checked_mul(bs64).ok_or(FsError::Corrupt)?)
                            .ok_or(FsError::Corrupt)?;
                        let byte_len = run_len.checked_mul(bs64).ok_or(FsError::Corrupt)?;
                        out.push(TrimSpan {
                            disk,
                            start_block: abs_b,
                            n_blocks: run_len,
                            byte_off,
                            byte_len,
                        });
                    }
                    total_blocks += run_len;
                    rel += run_len;
                    if total_blocks >= max_blocks || out.len() >= max_spans {
                        let next_b = seg_first + rel;
                        let busy: Vec<(u32, u64, u64)> = out
                            .iter()
                            .map(|s| (s.disk, s.start_block, s.start_block + s.n_blocks))
                            .collect();
                        alloc_ref.trim_busy_add(&busy);
                        return Ok((out, di as u32, next_b, true));
                    }
                }
                blk = seg_end;
            }
            di += 1;
            cur_blk = 0;
        }
        let busy: Vec<(u32, u64, u64)> = out
            .iter()
            .map(|s| (s.disk, s.start_block, s.start_block + s.n_blocks))
            .collect();
        self.alloc.trim_busy_add(&busy);
        Ok((out, disks.len() as u32, 0, false))
    }

    /// Physical blocks of `(region, disk)` marked used in the alloc map,
    /// with their 32-bit subblock bitmasks (`u32::MAX` when `s > 32` and all
    /// used) (fsck).
    pub(crate) fn used_blocks(&mut self, r: u32, disk: u32) -> Result<Vec<u64>, FsError> {
        Ok(self
            .used_block_masks(r, disk)?
            .into_iter()
            .map(|(b, _)| b)
            .collect())
    }

    /// `(block, subblock_mask)` of every block in `(region, disk)` that has at
    /// least one subblock marked used in the allocation map (fsck).
    pub(crate) fn used_block_masks(
        &mut self,
        r: u32,
        disk: u32,
    ) -> Result<Vec<(u64, u32)>, FsError> {
        let d = *self.geo.disk(disk)?;
        let (first, end) = self.geo.region_blocks(&d, r);
        let cap = self.geo.seg_capacity();
        let mut out = Vec::new();
        let mut k = 0;
        while first + k * cap < end {
            let seg_first = first + k * cap;
            let (a, exp) = self.segment(r, disk, k)?;
            let seg = SegmentRef::new(self.block(&a, &exp)?)?;
            for b in 0..seg.info().n_blocks {
                if let Some(bits) = seg.block_bits(b)
                    && bits.iter().any(|x| *x != 0)
                {
                    let mask = block_bits_u32(bits);
                    out.push((seg_first + u64::from(b), mask));
                }
            }
            k += 1;
        }
        Ok(out)
    }

    /// Set the exact subblock usage mask of `(disk, block)` (fsck repair of
    /// leaked or missing subblock bits).
    pub(crate) fn set_block_submask(
        &mut self,
        disk: u32,
        block: u64,
        want_mask: u32,
    ) -> Result<(), FsError> {
        let d = *self.geo.disk(disk)?;
        let r = self.geo.block_region(&d, block)?;
        let (first, _) = self.geo.region_blocks(&d, r);
        let cap = self.geo.seg_capacity();
        let rel = block - first;
        let (sa, exp) = self.segment(r, disk, rel / cap)?;
        let s = self.geo.subs_per_block();
        let b = (rel % cap) as u32;
        let ff = self.block_mut(&sa, &exp, |pl| {
            let mut g = Segment::new(pl)?;
            for i in 0..s {
                let want = if i < 32 {
                    (want_mask >> i) & 1 != 0
                } else {
                    want_mask == u32::MAX
                };
                g.set_range(b, i, 1, want, true)?;
            }
            Ok(g.as_ref().free_full())
        })?;
        self.seg_changed(&d, r, rel / cap, ff);
        Ok(())
    }

    /// Inodes of inode region `r` and their states (fsck, repair).
    pub(crate) fn ino_states(&mut self, r: u32) -> Result<Vec<(u64, InoState)>, FsError> {
        let (a, exp) = self.ino_map(r)?;
        let m = InoMapRef::new(self.block(&a, &exp)?)?;
        let mut out = Vec::new();
        m.for_each_used(0, |ino, st| out.push((ino, st)));
        Ok(out)
    }

    /// Non-free inodes of region `r` at or after `from` (header checked only:
    /// fast scan for `ISCAN`).
    pub(crate) fn ino_used_from(&mut self, r: u32, from: u64) -> Result<Vec<u64>, FsError> {
        self.ino_used_from_limit(r, from, usize::MAX)
    }

    /// Up to `limit` non-free, non-reserved inodes of region `r` at or after `from`.
    pub(crate) fn ino_used_from_limit(
        &mut self,
        r: u32,
        from: u64,
        limit: usize,
    ) -> Result<Vec<u64>, FsError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let (a, exp) = self.ino_map(r)?;
        let m = InoMapRef::open(self.block(&a, &exp)?)?;
        let mut out = Vec::with_capacity(limit.min(64));
        m.for_each_used_until(from, |ino, st| {
            if st != InoState::Reserved {
                out.push(ino);
                out.len() < limit
            } else {
                true
            }
        });
        Ok(out)
    }

    /// `UsedFlagged` inodes of region `r` at or after `from` (orphans and
    /// unfinished shifts, §10.3, §10.5).
    pub(crate) fn ino_flagged_from(&mut self, r: u32, from: u64) -> Result<Vec<u64>, FsError> {
        self.ino_flagged_from_limit(r, from, usize::MAX)
    }

    /// Up to `limit` `UsedFlagged` inodes of region `r` at or after `from`.
    pub(crate) fn ino_flagged_from_limit(
        &mut self,
        r: u32,
        from: u64,
        limit: usize,
    ) -> Result<Vec<u64>, FsError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let (a, exp) = self.ino_map(r)?;
        let m = InoMapRef::open(self.block(&a, &exp)?)?;
        let mut out = Vec::with_capacity(limit.min(64));
        m.for_each_flagged_until(from, |ino| {
            out.push(ino);
            out.len() < limit
        });
        Ok(out)
    }

    /// Mark `ino` an orphan (no links, still allocated) or not: the
    /// `ORPHAN` inode flag and the flag in its inode map, in the
    /// caller's transaction (§10.3, I.10). Orphans are freed by the last
    /// node using them, or found again by [`super::ops::Fs::orphans`] after
    /// a crash.
    pub(crate) fn set_orphan(&mut self, ino: u64, on: bool) -> Result<(), FsError> {
        let mut d = self.inode(ino)?;
        if on {
            d.flags |= tess_format::inode::iflags::ORPHAN;
        } else {
            d.flags &= !tess_format::inode::iflags::ORPHAN;
        }
        self.put_inode(ino, &d)?;
        self.sync_ino_flag(ino)
    }

    /// Set `ino` `UsedFlagged` in its inode map while it is an orphan or
    /// has a shift recorded (§10.5), else `Used`: either is found again
    /// after a crash, and one ending must not clear the other's flag.
    pub(crate) fn sync_ino_flag(&mut self, ino: u64) -> Result<(), FsError> {
        let d = self.inode(ino)?;
        let want = if d.flags & tess_format::inode::iflags::ORPHAN != 0
            || d.shift.op != tess_format::inode::shift_op::NONE
        {
            InoState::UsedFlagged
        } else {
            InoState::Used
        };
        let r = self.geo.ino_region(ino)?;
        let (a, exp) = self.ino_map(r)?;
        // Header checked only (InoMapRef::open): a full check counts
        // every state of the region, too much for every unlink.
        if InoMapRef::open(self.block(&a, &exp)?)?.state(ino) == Some(want) {
            return Ok(());
        }
        self.set_ino_state(ino, want)
    }

    /// Set the state of `ino` in its inode map (fsck repair).
    pub(crate) fn set_ino_state(&mut self, ino: u64, st: InoState) -> Result<(), FsError> {
        let r = self.geo.ino_region(ino)?;
        let (a, exp) = self.ino_map(r)?;
        self.block_mut(&a, &exp, |pl| Ok(InoMap::new(pl)?.set(ino, st)?))
    }
}

/// Region preference of the node at position `node_pos` among `n_nodes`:
/// regions `r` with `r % n_nodes == node_pos` first, then the others.
pub fn region_order(n: u32, node_pos: u32, n_nodes: u32) -> Vec<u32> {
    let n_nodes = n_nodes.max(1);
    let (mut own, mut other): (Vec<u32>, Vec<u32>) =
        (0..n).partition(|r| r % n_nodes == node_pos % n_nodes);
    own.append(&mut other);
    own
}

/// First inode at or after `from` starting a record unit (`per_unit`
/// inodes, aligned) whose inodes are all free.
fn free_unit(map: &InoMapRef<'_>, from: u64, per_unit: u64) -> Option<u64> {
    free_unit_in(map, from, u64::MAX, per_unit)
}

/// Subblock quarantine mask for `[sub_off .. sub_off + nsub)`.
pub(crate) fn subblock_mask(sub_off: u32, nsub: u16, s: u32) -> u32 {
    if u32::from(nsub) >= s || u32::from(nsub) >= 32 || sub_off >= 32 {
        return u32::MAX;
    }
    let width = u32::from(nsub).min(32 - sub_off);
    if width >= 32 {
        u32::MAX
    } else {
        ((1u32 << width) - 1) << sub_off
    }
}

fn block_bits_u32(bits: &[u8]) -> u32 {
    if bits.len() == 4 {
        let mut arr = [0u8; 4];
        arr.copy_from_slice(bits);
        u32::from_le_bytes(arr)
    } else if bits.iter().all(|x| *x == 0xFF) {
        u32::MAX
    } else {
        let mut m = 0u32;
        for (i, &b) in bits.iter().take(4).enumerate() {
            m |= u32::from(b) << (i * 8);
        }
        if m == 0 { 1 } else { m }
    }
}

/// Find the starting subblock offset of the tightest (best-fit) contiguous run
/// of at least `want` free subblocks in `bits` not overlapping `qmask`.
fn best_fit_sub_run(bits: &[u8], qmask: u32, s: u32, want: u16) -> Option<u32> {
    let want = u32::from(want);
    if s > 32 && qmask != 0 {
        return None;
    }
    let mut best: Option<(u32, u32)> = None;
    let mut run_start = 0u32;
    let mut run_len = 0u32;
    for i in 0..=s {
        let occupied = if i == s {
            true
        } else {
            let bit_used = bits
                .get((i / 8) as usize)
                .is_some_and(|x| (x >> (i % 8)) & 1 == 1);
            let bit_quar = i < 32 && (qmask >> i) & 1 == 1;
            bit_used || bit_quar
        };
        if !occupied {
            if run_len == 0 {
                run_start = i;
            }
            run_len += 1;
        } else {
            if run_len >= want {
                match best {
                    None => best = Some((run_len, run_start)),
                    Some((blen, _)) if run_len < blen => best = Some((run_len, run_start)),
                    _ => {}
                }
                if run_len == want {
                    break;
                }
            }
            run_len = 0;
        }
    }
    best.map(|(_, off)| off)
}

/// [`free_unit`] bounded to `[from, end)`.
fn free_unit_in(map: &InoMapRef<'_>, from: u64, end: u64, per_unit: u64) -> Option<u64> {
    let mut cur = from.div_ceil(per_unit) * per_unit;
    while cur.saturating_add(per_unit) <= end {
        let i = map.find_free(cur)?;
        if i >= end {
            return None;
        }
        let u = i / per_unit * per_unit;
        if u == i
            && u.saturating_add(per_unit) <= end
            && (u..u + per_unit).all(|j| map.state(j) == Some(InoState::Free))
        {
            return Some(u);
        }
        cur = (u + per_unit).max(cur + per_unit);
    }
    None
}

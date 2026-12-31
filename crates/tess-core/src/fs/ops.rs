//! The mounted file system: mount sequence, namespace operations, block
//! mapping for the data path, sync and unmount.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tess_format::block::BlockType;
use tess_format::desc::DiskEntry;
use tess_format::desc::{DESC_BLOCK_SIZE, FsDescriptor};
use tess_format::dir::ftype;
use tess_format::inode::{self, DiskInode, Ts, mode};
use tess_format::systab::{JournalSlot, SlotState, decode_table, encode_table};

use super::alloc::AllocState;
use super::bmap::Create;
use super::cache::{Alts, Cache, CommitAbort, Loc, Tx};
use super::dir::check_name;
use super::geo::{Disk, Geometry, Use, sysino};
use super::jnl::{Journal, Piece};
use super::opctx::{OpCtx, OpRead};
use super::{Ctx, FsError, ftype_of};
use crate::sync::{CellLock, CoreMutex, CoreRwLock, LockBackend, lock_class};
use tess_proto::msg::AllocReport;
use tess_proto::types::{Mode, TokenKey};

pub use super::dir::DirEntryOut;

/// Offset of descriptor slot B within the 1 MiB descriptor area (§7.2).
pub const DESC_SLOT_B: u64 = 512 * 1024;

/// `(logical_block, loc, byte_len, unwritten, inline)` returned by [`Fs::extents_bytes`].
pub type ByteExtent = (u64, Loc, u64, bool, bool);

/// Result of [`Fs::log_data`] / [`Fs::log_data_gen`] (§8.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoggedPiece {
    pub id: u64,
    pub loc: Loc,
    pub alt: Alts,
    /// True when this piece allocated a new block or subblock fragment into a
    /// hole (callers block concurrent reads/writes/grows on the same block
    /// until this piece is written home and invalidate cached `st_blocks`).
    pub new_block: bool,
    /// True when a full 64 KiB block was allocated and home write / replay
    /// must zero-pad the rest of the block around `data` (`PIECE_NEW_BLOCK`).
    pub zero_rest: bool,
}

use super::opctx::ReadPart;

/// How queued reads fill the cache.
#[derive(Debug, Default)]
struct ReadQueue {
    /// Reads queued by `queue_reads`: `(start, total_len) -> FIFO of unit slices`
    /// (length, cache tag, and token-hold guard), validated and split by `fill`
    /// / `read_end` without colliding across queued reads of different lengths
    /// at the same starting `Loc`.
    merged: alloc::collections::BTreeMap<(Loc, u32), VecDeque<Vec<ReadPart>>>,
    /// Reads of one copy of a unit (`Cache::retry_copy`): copy → unit.
    redirect: alloc::collections::BTreeMap<Loc, Loc>,
    /// Reads running without the mount lock ([`Fs::read_begin`]), by id.
    reading: alloc::collections::BTreeMap<u64, Reading>,
    /// The last id given.
    next: u64,
}

fn push_read_parts(
    map: &mut alloc::collections::BTreeMap<(Loc, u32), VecDeque<Vec<ReadPart>>>,
    loc: Loc,
    len: u32,
    parts: Vec<ReadPart>,
) {
    if parts.len() > 1
        || parts
            .first()
            .is_some_and(|p| p.tag.is_some() || p.guard.is_some())
    {
        map.entry((loc, len)).or_default().push_back(parts);
    }
}

fn pop_read_parts(
    map: &mut alloc::collections::BTreeMap<(Loc, u32), VecDeque<Vec<ReadPart>>>,
    loc: Loc,
    len: u32,
) -> Option<Vec<ReadPart>> {
    let q = map.get_mut(&(loc, len))?;
    let parts = q.pop_front();
    if q.is_empty() {
        map.remove(&(loc, len));
    }
    parts
}

/// A read taken by [`Fs::read_begin`]: the unit it fills (`unit`, the
/// first of `parts` units next to each other), where it reads (`read`: a
/// copy of `unit` when one copy alone is read), and its start time.
#[derive(Debug)]
struct Reading {
    unit: Loc,
    read: Loc,
    parts: Vec<ReadPart>,
    start: u64,
}

/// How a read run without the mount lock ended ([`Fs::read_end`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadEnd {
    Installed,
    Stale,
    Failed,
}

/// I/O requested by the core. Execute strictly in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IoReq {
    /// Read `len` bytes and pass them to [`Fs::fill`] (under `loc`). The
    /// same bytes are at each of `alt` (other copies, §12): read the
    /// first copy whose disk can be read.
    Read { loc: Loc, len: u32, alt: Alts },
    /// Write `data` at `loc` and at each of `alt` (other copies): done
    /// once every copy on a disk that is not down has it, and one on a
    /// disk that is up. A copy on a down disk is left (repaired when its
    /// disk comes back).
    Write { loc: Loc, data: Vec<u8>, alt: Alts },
    /// Write `len` zero bytes (at every copy, as [`IoReq::Write`]).
    Zero { loc: Loc, len: u64, alt: Alts },
    /// Copy `len` bytes from `from` (or one of its copies `from_alt`) to
    /// `to` and its copies `alt` (copy-on-write, §16.1; migration).
    /// `spare`: another copy of the block is good without these, so they may
    /// all be on down disks; else one must be written.
    Copy {
        from: Loc,
        from_alt: Alts,
        to: Loc,
        alt: Alts,
        len: u64,
        spare: bool,
    },
    /// Make previous writes to `disk` durable.
    Flush { disk: u32 },
    /// Make every write the embedder completed so far durable, on every
    /// disk: file data it wrote outside this queue too (ordered data,
    /// §8.2). A commit group with block images starts with it.
    FlushData,
    /// Make the file data the embedder wrote outside this queue durable,
    /// on every disk: not the units it wrote home for this queue, nor the
    /// pieces of the write cache (both are in the journal). A lazy commit
    /// group with block images starts with it (§8.6).
    FlushFiles,
}

/// Metadata blocks of one inode a repair step does at most (§18.2).
pub const REPAIR_WINDOW: u32 = 64;

/// Blocks of one whole-range mapping from which it counts as writeback of
/// a large file ([`Fs::bulk_needs_sync`]); also the most an embedder maps
/// in one call.
pub const BULK_MAP_BLOCKS: u32 = 256;

/// Whether a write to the block needs a write intent (§12.4a): it has more
/// than one copy, though the write may go to one only. The others' stale
/// bits, set as it was mapped, are not committed yet.
fn has_copies(m: &super::bmap::Mapped) -> bool {
    m.ptr.replicas().count() > 1
}

/// Write intent state of a mount or recovery handle (§12.4a).
#[derive(Debug, Default)]
struct IntentState {
    /// Intent groups written.
    groups: u64,
    /// Intents a replay found, and blocks whose copies it made agree.
    found: u64,
    resyncs: u64,
    /// Files whose copies a recovery handle makes agree: the failed node
    /// held their range token in XW, so it may have had writes in flight
    /// and nobody else writes them before the recovery is done.
    recover_files: alloc::collections::BTreeSet<u64>,
    /// The write epoch the last commit was built in, and the last one a
    /// commit built in it (or later) is durable of.
    built: u32,
    covered: u32,
    /// The intents found by the replay were resolved.
    resolved: bool,
    /// Some could not be (inode 0, or own journal at a shared mount):
    /// copies may differ until a scrub.
    unresolved: bool,
    /// Move intents found by the replay were resolved (§7.9).
    moves_resolved: bool,
    /// Frozen `(pool, region)` alloc regions held in `XW` by the failed node
    /// during cluster recovery (`None` = standalone recovery, all regions safe).
    recover_regions: Option<alloc::collections::BTreeSet<(u16, u32)>>,
    /// Move intents deferred to a token-locked mount because their `AllocRegion`
    /// was not held by the failed node at crash time.
    pending_moves: Vec<(u64, u64, tess_format::addr::DiskAddr, u16)>,
}

/// One disk of the file system as opened by the embedder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MountDisk {
    pub index: u32,
    pub nsd_id: [u8; 16],
    /// `label.data_start`.
    pub data_start: u64,
}

/// Attributes of an inode, as needed by the VFS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Attr {
    pub ino: u64,
    pub generation: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    /// 512-byte sectors allocated.
    pub blocks: u64,
    pub atime: Ts,
    pub mtime: Ts,
    pub ctime: Ts,
    pub btime: Ts,
    /// `iflags::USER` bits (`chattr`).
    pub flags: u32,
    /// `true` when `xattr_len == 0 && xattr_blk.is_hole()`, allowing the VFS
    /// to negatively cache POSIX ACLs without reading the inode record (§16.5).
    pub no_xattr: bool,
}

/// Attribute changes for [`Fs::setattr`]; `None` leaves a field as is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SetAttr {
    pub mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub size: Option<u64>,
    pub atime: Option<Ts>,
    pub mtime: Option<Ts>,
    pub ctime: Option<Ts>,
    /// `size` is a truncate (`truncate(2)`): free the blocks past it
    /// whatever the recorded size. Without it, `size` only publishes the
    /// embedder's file size (inode writeback) and frees blocks only below
    /// the recorded size: blocks past a size read a moment ago may belong
    /// to a write that extends the file right now.
    pub truncate: bool,
    /// `size`, `mtime` and `ctime` only grow (inode writeback of a node
    /// holding part of the file's bytes, §9.2: another node may have made
    /// the file longer, or changed it later).
    pub grow: bool,
    /// New `iflags::USER` bits (`chattr`); other bits are kept.
    pub flags: Option<u32>,
    /// Record one uncached read in `FILE_HEAT` (§17.4).
    pub bump_heat: bool,
    /// When non-zero, fail with [`FsError::Stale`] if the inode's generation
    /// differs (§10.4).
    pub expected_gen: u32,
}

/// Owner and type of a new inode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NewInode {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    /// Log slot of the node the file is made for: `None` for this one,
    /// else the node a directory metanode runs the create for (§9.8). The
    /// inode comes from that node's inode regions, in a record unit of its
    /// files only.
    pub for_slot: Option<u16>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StatFs {
    pub block_size: u64,
    pub blocks: u64,
    pub free_blocks: u64,
    /// Free blocks a file can still use for data: the free blocks minus
    /// the indirect blocks mapping them would take, and a small reserve
    /// for metadata (directories, inodes, allocation maps).
    pub avail_blocks: u64,
    pub files: u64,
    /// Inodes not in use.
    pub free_files: u64,
}

/// Most segments (and inode regions) in one allocation report.
const ALLOC_REPORT_MAX: usize = 4096;

/// Data blocks one file can be given out of `free` (`f_bavail`): the
/// allocator keeps [`super::alloc::RESERVE_BLOCKS`] for operations that
/// free space (§10.6), and every data block needs its share of the
/// indirect blocks above it (a level-1 block maps `ptrs_per_ind` of them,
/// a level-2 block that many level-1 blocks, ...).
fn avail_blocks(free: u64, bs: usize, reserve: u64) -> u64 {
    let per = tess_format::inode::ptrs_per_ind(bs) as u64;
    let n = free.saturating_sub(reserve);
    let data = n.saturating_sub(n.div_ceil(per + 1));
    let mut upper = 0;
    let mut span = per;
    while let Some(s) = span.checked_mul(per) {
        let k = data.div_ceil(s);
        upper += k;
        if k <= 1 {
            break;
        }
        span = s;
    }
    data.saturating_sub(upper)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Descriptor,
    Tables,
    Journal,
    MarkDirty,
    Stats,
    Ready,
    Unmounted,
    /// Recovery handle: the failed node's journal was replayed and
    /// checkpointed.
    Recovered,
}

pub struct Fs<L: LockBackend = CellLock> {
    fs_id: [u8; 16],
    node_pos: u32,
    n_nodes: u32,
    pub(super) slot: u16,
    disks: Vec<MountDisk>,
    stage: Stage,
    geo: Option<Geometry>,
    desc: Option<Box<FsDescriptor>>,
    pub(super) cache: alloc::boxed::Box<Cache<L>>,
    pub(super) alloc: alloc::boxed::Box<AllocState<L>>,
    /// Transaction-commit barrier (§11.2, §11.10): shared across concurrent
    /// sharded `Tx::commit_concurrent` applies, exclusive for atomic journal
    /// dirty-unit snapshots (`sync_begin`) and wide (>7 bucket) commits.
    pub(super) tx_commit_sem: alloc::boxed::Box<L::RwLock<()>>,
    /// What concurrent operations are adding to the dirty metadata (§8.2).
    room: super::room::Room,
    pub(super) jnl: Option<Journal>,
    /// Lazy commits (§8.6): [`Fs::set_lazy_home`].
    lazy_home: bool,
    /// Operations never commit themselves: [`Fs::set_defer_commit`].
    defer_commit: bool,
    /// The running operation maps data blocks for writing: it waits for
    /// a commit earlier than the others ([`Fs::bulk_needs_sync`]).
    bulk: bool,
    /// Writes queued outside a commit (heals, symlink data, resyncs,
    /// descriptors): the embedder may count them with the units a commit
    /// writes home, which a lazy group does not flush, so the next group
    /// is full (§8.6).
    foreign: AtomicBool,
    /// Metadata tokens whose units this node's journal imaged, with the
    /// LSN of the last group that did; `replay_untagged`, the last group
    /// imaging a unit read under no token. A token none of whose units a
    /// replay applies (none imaged since [`Journal::replay_from`]) and
    /// none dirty is given up without a commit and checkpoint
    /// ([`Fs::revoke_needs_commit`]).
    replay_keys: alloc::collections::BTreeMap<TokenKey, u64>,
    replay_untagged: Option<u64>,
    /// Inode record units every record of which this node freed, or whose
    /// inode a metanode unlinked for the node that frees it
    /// ([`Fs::give_back`]): their tokens go back to the token server once nothing needs a commit to
    /// give them up ([`Fs::shed_ready`], §9.8). Kept, the next node to
    /// make an inode there (the metanode making this node's files) had
    /// to revoke them one at a time; given back, its first request takes
    /// a run of them at once (prefetch takes free keys only).
    shed: L::Mutex<alloc::collections::BTreeSet<TokenKey>>,
    queue: VecDeque<IoReq>,
    /// Bytes of the reads in `queue` (`reads_backlog_full` asked for a
    /// sum over the queue on every call: an eighth of fsck's time).
    queued_reads: u64,
    /// File data block `(ino, logical)` of the queued zero and copy
    /// writes, by location, and of the one popped last: a copy it misses
    /// is marked stale (§12.7).
    io_owner: alloc::collections::BTreeMap<Loc, (u64, u64)>,
    cur_owner: Option<(u64, u64)>,
    /// An operation whose changes must be durable before it is done
    /// (`TxExtra::commit_first`) has made them, and is not done yet.
    owes_commit: bool,
    /// Copies that missed a write, marked stale before the next commit.
    missed: Vec<super::missed::Mark>,
    /// Missed-update list state (§12.4).
    /// Boxed: `Fs` is built on the kernel stack (2 KiB frames).
    pub(super) miss: alloc::boxed::Box<super::missed::MissState>,
    /// The journal was replayed (recovery handle).
    replayed: bool,
    /// The disks whose free space was last counted (at mount or a reload).
    free_counted: Option<Vec<(u32, u64)>>,
    /// Bad metadata copies rewritten from a good one (§12.3).
    pub heals: u64,
    /// Write intent state (§12.4a). Boxed: `Fs` is built on the kernel
    /// stack.
    intent: alloc::boxed::Box<IntentState>,
    /// Other slots' list blocks were dropped from the cache for the
    /// repair scope being loaded (kept across its `Need` retries).
    pub(super) miss_forgot: bool,
    /// How queued reads fill the cache. Boxed: `Fs` is built on the
    /// kernel stack.
    rq: alloc::boxed::Box<ReadQueue>,
    /// Results of a check in progress, kept across its `Need` retries.
    /// Boxed: `Fs` is built on the kernel stack.
    pub(super) fsck_memo: Option<alloc::boxed::Box<super::fsck::Memo>>,
    /// Progress of `activate_fileset_links_step` across bounded steps and
    /// `Need` retries. Boxed: `Fs` is built on the kernel stack.
    pub(super) link_scan: Option<alloc::boxed::Box<super::fileset::LinkScan>>,
    /// Transient progress of `fileset_delete_step` across bounded steps and
    /// `Need` / `NeedTok` retries. Boxed: `Fs` is built on the kernel stack.
    pub(super) del_scan: Option<alloc::boxed::Box<super::fileset::DelScan>>,
    /// Offline tools: a disk may be any mirror member, not only the one
    /// the disk table names (the admin chose the device).
    any_member: bool,
    failed: bool,
    /// Why the last call failed with `Inval`, when known (for the log).
    why: &'static str,
    /// The disk `add_disk` is adding (in the geometry, not yet in the
    /// disk table).
    adding: Option<u32>,
    /// After an I/O error, keep serving operations that change nothing
    /// (`errors=remount-ro`, the default) instead of failing them all.
    ro_on_error: bool,
    /// Shut down (`FS_IOC_SHUTDOWN`): everything fails.
    shut: bool,
    /// Boxed: keeps `Fs` well below the 2048-byte kernel stack frame limit.
    pub(super) locks: alloc::boxed::Box<super::Locks<L>>,
    /// Recovery handle (§8.4): replay another node's log slot, nothing
    /// else.
    recover: bool,
    /// Placement rules (§17.2), from the configuration. Boxed: `Fs` is
    /// built on the kernel stack.
    policy: alloc::boxed::Box<crate::policy::Policy>,
    /// Descriptor slot (0 = A, 1 = B) holding the committed descriptor on
    /// each disk read (by disk index), as read or last written.
    desc_active: Vec<(u32, Option<usize>)>,
    /// The cached descriptor slots were dropped for a fresh read (kept
    /// across the retries of one call).
    desc_dropped: bool,
    /// Journal commits and the bytes of metadata they logged (§21.1).
    pub commits: u64,
    pub commit_bytes: u64,
    /// The commit whose I/O the embedder runs without the mount lock
    /// ([`Fs::sync_begin`]), and the id of the next one.
    commit_open: Option<u64>,
    commit_next: u64,
    /// Deferred `replay_keys` prune threshold for an in-flight non-lazy commit
    /// (`sync_begin`), applied only once `sync_end(ok=true)` makes it durable.
    commit_prune_tail: Option<u64>,
    /// Conservative `jnl.replay_from()` saved before `sync_begin` advanced
    /// `images_from`, so `revoke_needs_commit` keeps protecting older groups
    /// until `sync_end(ok=true)`.
    commit_prev_from: Option<Option<u64>>,
    /// Id of the next piece the write cache logs (§8.6).
    piece_next: u64,
    /// Inside `sync`, folding quota changes (its transaction must not
    /// commit first).
    folding: bool,
    /// Log slot of the node the last create made its inode for
    /// ([`NewInode::for_slot`]): the token prefetch while it waits
    /// (`next_inode_keys`) guesses that node's next inodes.
    pub(super) ino_slot: Option<u16>,
    /// Copies of new files' data blocks set by the embedder (0: none) and
    /// the descriptor's default (§12.1).
    default_copies: u8,
    desc_repl_data: u8,
    /// Metadata copies from the configuration (0: the descriptor's).
    meta_copies: u8,
    desc_repl_meta: u8,
    /// Re-read the descriptor, disk and pool tables and this node's
    /// journal block list before the next operation: the barrier token
    /// was (re)granted, and its holder may have changed them (§10.1,
    /// §18.2).
    reload: bool,
    /// Disk indices removed from the file system (no access, not in the
    /// descriptor set).
    removed: alloc::collections::BTreeSet<u32>,
    /// A geometry reload dropped the cached tables and is reading them.
    reload_started: bool,
    /// Block of the snapshot table, once read (§16.1).
    pub(super) snaptab_addr: Option<tess_format::addr::DiskAddr>,
    /// Snapshot (by id) read through instead of the live file system
    /// (§16.1), set around read calls on snapshot inodes
    /// ([`Fs::set_view`]); resolved to its slot when the operation runs.
    view: Option<u64>,
    /// Whether the cluster's committed feature level allows `INCOMPAT_TIERING`.
    tiering_allowed: bool,
    /// Whether the cluster's committed feature level allows `INCOMPAT_FILESET_LINKS`.
    pub(super) fileset_links_allowed: bool,
    /// Whether the cluster's committed feature level allows `INCOMPAT_SUBBLOCKS`.
    pub(super) subblocks_allowed: bool,
    /// Whether the cluster's committed feature level allows `INCOMPAT_DIR_INLINE`.
    pub(super) dir_inline_allowed: bool,
    /// Whether the cluster's committed feature level allows `INCOMPAT_LOGICAL_LOG`.
    pub(super) logical_log_allowed: bool,
    /// Whether the cluster's committed feature level is >= 15 (`MoveIntent`, `DirDedup`, §18.4).
    pub(super) level15_allowed: bool,
    /// `FILE_HEAT` tracking period in minutes (§17.4; 0: off).
    heat_period_mins: u32,
    /// Percentage of `FILE_HEAT` lost per unaccessed period (1..=99).
    heat_loss_pct: u8,
    /// Most recently read/looked-up directory inode for `RO` token piggybacking (§9.3).
    active_ro_dir: AtomicU64,
    /// Conservative lockless mirror of `!geo.snaps.is_empty()` (§11.6, §16.1):
    /// initialized `true` and set `true` whenever a barrier reload is pending,
    /// cleared to `false` only once `set_snaps` confirms no snapshots exist.
    pub(super) has_snaps: AtomicBool,
}

/// A disk to add to an unmounted file system (`tess fs add-disk`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewDisk {
    pub nsd_id: [u8; 16],
    /// `label.data_start` and the smallest `label.data_end` of its members.
    pub data_start: u64,
    pub data_end: u64,
    pub fg: u32,
    pub pool: u16,
    pub usage: tess_format::desc::DiskUsage,
}

pub(super) fn attr(ino: u64, d: &DiskInode, geo: &Geometry) -> Attr {
    Attr {
        ino,
        generation: d.generation,
        mode: d.mode,
        nlink: d.nlink,
        uid: d.uid,
        gid: d.gid,
        rdev: d.rdev,
        size: if d.is_dir() { 0 } else { d.size },
        blocks: d.nsub * geo.sub_size() / 512,
        atime: d.atime,
        mtime: d.mtime,
        ctime: d.ctime,
        btime: d.btime,
        flags: d.flags & tess_format::inode::iflags::USER,
        no_xattr: d.xattr_len == 0 && d.xattr_blk.is_hole(),
    }
}

/// Keep `Fs` well under the 2048-byte kernel stack frame limit (`open_core`).
const _: () = assert!(core::mem::size_of::<Fs>() <= 1280);

type DescReplica = (u32, [Option<Box<FsDescriptor>>; 2]);

#[inline(never)]
fn decode_desc_box(b: &[u8], fs_id: &[u8; 16]) -> Option<Box<FsDescriptor>> {
    let mut d = Box::new(FsDescriptor::EMPTY);
    d.decode_block_into(b).ok()?;
    (d.fs_id == *fs_id).then_some(d)
}

#[inline(never)]
fn choose_boxed_descriptor(replicas: &[DescReplica]) -> Result<Box<FsDescriptor>, FsError> {
    let refs: Vec<(u32, [Option<&FsDescriptor>; 2])> = replicas
        .iter()
        .map(|(d, r)| (*d, [r[0].as_deref(), r[1].as_deref()]))
        .collect();
    let best = tess_format::desc::choose_descriptor_refs(&refs).map_err(FsError::from)?;
    let mut out = Box::new(FsDescriptor::EMPTY);
    (*out).clone_from(best);
    Ok(out)
}

/// Units remembered by [`Fs::free_inode`] for [`Fs::shed_ready`] at most
/// (a 16-byte key each).
const SHED_MAX: usize = 65536;

impl Fs<CellLock> {
    /// Prepare to mount file system `fs_id` from `disks` (every disk of the
    /// file system, any order) as log slot `slot`. `node_pos`/`n_nodes`
    /// select this node's preferred allocation regions.
    pub fn new(
        fs_id: [u8; 16],
        slot: u16,
        node_pos: u32,
        n_nodes: u32,
        disks: Vec<MountDisk>,
        cache_bytes: usize,
    ) -> Self {
        Self::new_with_lock(fs_id, slot, node_pos, n_nodes, disks, cache_bytes)
    }

    /// A handle that replays and checkpoints log slot `slot` of a failed
    /// node (§8.4) instead of mounting: [`Fs::mount`] returns `Ok` once
    /// done. The caller must hold off every node that could change the
    /// metadata the failed node held (its tokens are in recovery).
    pub fn recovery(fs_id: [u8; 16], slot: u16, disks: Vec<MountDisk>, cache_bytes: usize) -> Self {
        Self::recovery_with_lock(fs_id, slot, disks, cache_bytes)
    }
}

impl<L: LockBackend> Fs<L> {
    /// Prepare to mount file system `fs_id` using lock backend `L` (§11.1, §11.2).
    pub fn new_with_lock(
        fs_id: [u8; 16],
        slot: u16,
        node_pos: u32,
        n_nodes: u32,
        mut disks: Vec<MountDisk>,
        cache_bytes: usize,
    ) -> Self {
        disks.sort_unstable_by_key(|d| d.index);
        Self {
            fs_id,
            node_pos,
            n_nodes,
            slot,
            disks,
            stage: Stage::Descriptor,
            geo: None,
            desc: None,
            cache: alloc::boxed::Box::new(Cache::new(cache_bytes)),
            alloc: alloc::boxed::Box::default(),
            tx_commit_sem: alloc::boxed::Box::new(L::RwLock::new_in((), lock_class::TX_COMMIT)),
            room: super::room::Room::default(),
            jnl: None,
            lazy_home: false,
            defer_commit: false,
            bulk: false,
            foreign: AtomicBool::new(false),
            replay_keys: alloc::collections::BTreeMap::new(),
            replay_untagged: None,
            shed: L::Mutex::new_in(alloc::collections::BTreeSet::new(), lock_class::CACHE_META),
            queue: VecDeque::new(),
            queued_reads: 0,
            io_owner: alloc::collections::BTreeMap::new(),
            cur_owner: None,
            owes_commit: false,
            missed: Vec::new(),
            miss: alloc::boxed::Box::default(),
            miss_forgot: false,
            replayed: false,
            free_counted: None,
            heals: 0,
            intent: alloc::boxed::Box::default(),
            rq: alloc::boxed::Box::default(),
            fsck_memo: None,
            link_scan: None,
            del_scan: None,
            any_member: false,
            failed: false,
            why: "",
            adding: None,
            ro_on_error: true,
            shut: false,
            locks: alloc::boxed::Box::default(),
            recover: false,
            policy: alloc::boxed::Box::default(),
            desc_active: Vec::new(),
            desc_dropped: false,
            commits: 0,
            commit_bytes: 0,
            commit_open: None,
            commit_next: 1,
            commit_prune_tail: None,
            commit_prev_from: None,
            piece_next: 1,
            folding: false,
            ino_slot: None,
            default_copies: 0,
            desc_repl_data: 1,
            meta_copies: 0,
            desc_repl_meta: 1,
            reload: false,
            removed: alloc::collections::BTreeSet::new(),
            reload_started: false,
            view: None,
            snaptab_addr: None,
            tiering_allowed: true,
            fileset_links_allowed: true,
            subblocks_allowed: true,
            dir_inline_allowed: true,
            logical_log_allowed: true,
            level15_allowed: true,
            heat_period_mins: 0,
            heat_loss_pct: 10,
            active_ro_dir: AtomicU64::new(0),
            has_snaps: AtomicBool::new(true),
        }
    }

    /// Recovery handle with custom lock backend `L`.
    pub fn recovery_with_lock(
        fs_id: [u8; 16],
        slot: u16,
        disks: Vec<MountDisk>,
        cache_bytes: usize,
    ) -> Self {
        let mut f = Self::new_with_lock(fs_id, slot, 0, 1, disks, cache_bytes);
        f.recover = true;
        f
    }

    /// Next I/O to perform.
    /// Queue writes of the embedder's after those already queued (labels
    /// of an added disk).
    pub fn queue_io(&mut self, ios: impl IntoIterator<Item = IoReq>) {
        self.foreign.store(true, Ordering::Release);
        self.queue.extend(ios);
    }

    /// Metadata cache: bytes cached and dirty.
    pub fn cache_bytes(&self) -> (u64, u64) {
        (self.cache.bytes() as u64, self.cache.dirty_bytes() as u64)
    }

    /// Metadata cache capacity in bytes.
    pub fn cache_cap(&self) -> usize {
        self.cache.cap()
    }

    /// Resize the per-mount metadata cache capacity online (§11.10).
    /// Evict every clean entry from the metadata cache (for cold-cache testing).
    pub fn drop_clean_cache(&self) {
        self.cache.drop_clean();
    }

    pub fn set_cache_bytes(&mut self, bytes: usize) {
        self.cache.set_cap(bytes);
    }

    /// Reads queued or asked for exceed a quarter of the cache: a caller
    /// collecting misses (fsck) stops there, so the reads of one round do
    /// not evict each other before the next round uses them.
    pub(super) fn reads_backlog_full(&self) -> bool {
        self.queued_reads as usize + self.cache.wanted_bytes() >= self.cache.cap() / 4
    }

    /// The next I/O. Writes that follow each other in the queue and on a
    /// disk go as one (up to [`MERGE_MAX`] bytes): a commit writes many
    /// units to the journal and then home, each its own synchronous disk
    /// I/O before. The order of the queue is kept.
    pub fn pop_io(&mut self) -> Option<IoReq> {
        let first = self.queue.pop_front()?;
        // The file data block of a zero or copy write (a copy it misses
        // is marked stale: `Fs::missed_copy`).
        self.cur_owner = match &first {
            IoReq::Zero { loc, .. } => self.io_owner.remove(loc),
            IoReq::Copy { to, .. } => self.io_owner.remove(to),
            _ => None,
        };
        if let IoReq::Read { len, .. } = &first {
            self.queued_reads = self.queued_reads.saturating_sub(u64::from(*len));
        }
        Some(merge_writes(first, &mut self.queue))
    }

    /// Bytes read for an [`IoReq::Read`].
    /// Trace metadata block reads and writes with their versions (§7.3,
    /// debugging): see [`Fs::take_meta_events`].
    pub fn set_meta_trace(&mut self, on: bool) {
        self.cache.set_trace(on);
    }

    /// Up to `max` traced metadata events, oldest first.
    pub fn take_meta_events(&mut self, max: usize) -> Vec<super::cache::MetaEvent> {
        self.cache.take_events(max)
    }

    /// Build the [`ReadPart`] for a wanted read at `loc`, binding its cache tag
    /// and current continuous-hold token generation when locking is active.
    /// Returns `None` if locking is active on a ready mount and the covering
    /// token is no longer held.
    fn read_part(&self, loc: Loc, len: u32, key: Option<TokenKey>) -> Option<ReadPart> {
        if !self.locks.is_enabled() || self.stage != Stage::Ready {
            return Some(ReadPart {
                len,
                tag: key,
                guard: None,
            });
        }
        let tag = key.or_else(|| self.cache.key_of(loc));
        if let Some(k) = tag {
            let g = self.locks.grant_gen(&k)?;
            Some(ReadPart {
                len,
                tag: Some(k),
                guard: Some((k, g)),
            })
        } else {
            let b = barrier_key();
            let g = self.locks.grant_gen(&b)?;
            Some(ReadPart {
                len,
                tag: None,
                guard: Some((b, g)),
            })
        }
    }

    /// Whether a queued or in-flight read part's covering token is still held
    /// continuously (no `Ro -> Nl` or `Ro -> Nl -> Ro` revoke occurred since it
    /// was queued, §9.4, §11.2).
    #[inline]
    fn part_guard_valid(&self, p: &ReadPart) -> bool {
        !self.locks.is_enabled()
            || self.stage != Stage::Ready
            || p.guard
                .is_none_or(|(k, g)| self.locks.grant_gen(&k) == Some(g))
    }

    pub fn fill(&mut self, loc: Loc, data: Vec<u8>) {
        let loc = self.rq.redirect.remove(&loc).unwrap_or(loc);
        let total = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let Some(parts) = pop_read_parts(&mut self.rq.merged, loc, total) else {
            self.cache.fill(loc, data);
            return;
        };
        if let [p] = parts.as_slice()
            && p.len as usize == data.len()
        {
            if self.part_guard_valid(p) {
                self.cache.fill_tagged(loc, data, p.tag);
            }
            return;
        }
        let mut at = 0usize;
        for p in parts {
            let n = p.len as usize;
            let Some(b) = data.get(at..at + n) else { break };
            if self.part_guard_valid(&p) {
                self.cache
                    .fill_tagged(Loc::new(loc.disk, loc.off + at as u64), b.to_vec(), p.tag);
            }
            at += n;
        }
    }

    /// The read of `loc` failed on every copy. A descriptor copy (§7.2) is
    /// then just missing, as on a down disk: the read is taken as done
    /// (an empty slot, which counts for no generation) and `true` is
    /// returned; the quorum of the others decides. Anything else: `false`,
    /// an I/O error ([`Fs::io_error`]).
    pub fn read_failed(&mut self, loc: Loc, len: u64) -> bool {
        let l32 = u32::try_from(len).unwrap_or(u32::MAX);
        if !self.is_desc_slot(loc, len)
            || self
                .rq
                .merged
                .get(&(loc, l32))
                .and_then(VecDeque::front)
                .is_some_and(|p| p.len() > 1)
        {
            return false;
        }
        let loc = self.rq.redirect.remove(&loc).unwrap_or(loc);
        pop_read_parts(&mut self.rq.merged, loc, l32);
        self.cache.fill(loc, alloc::vec![0; DESC_BLOCK_SIZE]);
        true
    }

    fn is_desc_slot(&self, loc: Loc, len: u64) -> bool {
        len == DESC_BLOCK_SIZE as u64
            && self.disks.iter().any(|d| {
                d.index == loc.disk
                    && d.data_start != 0
                    && (loc.off == d.data_start || loc.off == d.data_start + DESC_SLOT_B)
            })
    }

    /// Take the read at the head of the queue to run without the mount
    /// lock (§8.1): its id, then [`Fs::read_end`] with what it read. None
    /// when the next I/O is not a read (the queue keeps its order).
    ///
    /// The read carries how to split it into units, so reads queued by
    /// other operations meanwhile don't mix with it, and it is installed
    /// only if none of its units changed while it ran ([`Cache::rd_begin`]):
    /// a unit written here and then written home and evicted, or dropped
    /// with its token and changed by another node, would otherwise come
    /// back older than it is.
    pub fn read_begin(&mut self) -> Option<(u64, IoReq)> {
        // Untracked map recounts (`count_free`) must run under exclusive mount
        // lock so other threads cannot observe untagged units before
        // `drop_clean()` clears them.
        if self.alloc.is_counting() {
            return None;
        }
        while matches!(self.queue.front(), Some(IoReq::Read { .. })) {
            let req = self.queue.pop_front()?;
            let IoReq::Read { loc, len, alt } = req else {
                return None;
            };
            self.queued_reads = self.queued_reads.saturating_sub(u64::from(len));
            let unit = self.rq.redirect.remove(&loc).unwrap_or(loc);
            let parts = pop_read_parts(&mut self.rq.merged, unit, len)
                .unwrap_or_else(|| alloc::vec![ReadPart::plain(len)]);
            if !parts.iter().any(|p| self.part_guard_valid(p)) {
                continue;
            }
            let mut locs = Vec::with_capacity(parts.len());
            let mut at = 0u64;
            for p in &parts {
                locs.push(Loc::new(unit.disk, unit.off + at));
                at += u64::from(p.len);
            }
            let start = self.cache.rd_begin(&locs);
            self.rq.next += 1;
            let id = self.rq.next;
            self.rq.reading.insert(
                id,
                Reading {
                    unit,
                    read: loc,
                    parts,
                    start,
                },
            );
            return Some((id, IoReq::Read { loc, len, alt }));
        }
        None
    }

    /// The read `id` ([`Fs::read_begin`]) was not run (no memory for its
    /// buffer): forgotten, nothing installed.
    pub fn read_drop(&mut self, id: u64) {
        let Some(r) = self.rq.reading.remove(&id) else {
            return;
        };
        let mut at = 0u64;
        for p in &r.parts {
            self.cache
                .rd_end(Loc::new(r.unit.disk, r.unit.off + at), r.start);
            at += u64::from(p.len);
        }
    }

    /// The read `id` ([`Fs::read_begin`]) ended with `data` (`None`: it
    /// failed on every copy). Returns whether it was installed whole
    /// (`Installed`; only then may its bytes rewrite a bad copy), dropped
    /// because a unit changed meanwhile (`Stale`: the operation reads it
    /// again), or failed (`Failed`: an I/O error, except a descriptor copy,
    /// which is just missing as in [`Fs::read_failed`]).
    pub fn read_end(&mut self, id: u64, data: Option<&[u8]>) -> ReadEnd {
        let Some(r) = self.rq.reading.remove(&id) else {
            return ReadEnd::Stale;
        };
        let mut all = true;
        let mut at = 0u64;
        for p in &r.parts {
            let l = Loc::new(r.unit.disk, r.unit.off + at);
            let rd_ok = self.cache.rd_end(l, r.start);
            let current = rd_ok && self.part_guard_valid(p);
            all &= current;
            if current && let Some(d) = data {
                let b = usize::try_from(at)
                    .ok()
                    .and_then(|a| d.get(a..a.checked_add(p.len as usize)?));
                match b {
                    Some(b) => self.cache.fill_tagged(l, b.to_vec(), p.tag),
                    None => all = false,
                }
            }
            at += u64::from(p.len);
        }
        match data {
            Some(_) if all => ReadEnd::Installed,
            Some(_) => ReadEnd::Stale,
            None if !all => ReadEnd::Stale,
            None if r.parts.len() == 1 && self.is_desc_slot(r.read, at) => {
                self.cache.fill(r.unit, alloc::vec![0; DESC_BLOCK_SIZE]);
                ReadEnd::Installed
            }
            None => ReadEnd::Failed,
        }
    }

    /// An I/O failed: refuse further changes. Changes not yet
    /// committed are dropped, so reads see what the disks hold; with
    /// `errors=remount-ro` reads go on.
    pub fn io_error(&mut self) {
        if !self.failed && self.ro_on_error {
            self.cache.drop_all();
        }
        self.failed = true;
    }

    /// Forced shutdown (`FS_IOC_SHUTDOWN`, §15.7): with `flush` dirty
    /// metadata is committed first, else it is dropped; every further
    /// operation fails. Every earlier commit was written home already (the
    /// embedder drains each call's I/O), so the journal is checkpointed:
    /// other nodes may change what it logged once this node's tokens go.
    pub fn shutdown(&mut self, flush: bool) -> Result<(), FsError> {
        if flush {
            self.sync()?;
        } else {
            self.cache.drop_all();
            self.queue.clear();
            self.queued_reads = 0;
        }
        let r = self.checkpoint();
        self.failed = true;
        self.shut = true;
        r
    }

    /// Why the last call failed with `Inval` (empty if not known); cleared.
    pub fn take_why(&mut self) -> &'static str {
        core::mem::take(&mut self.why)
    }

    /// An inode allocated from a record that was not free with an empty
    /// tail (made so by the allocation, §7.5): `None` when there is none
    /// to report.
    pub fn take_stale_rec(&mut self) -> Option<u64> {
        self.cache.take_stale_rec()
    }

    pub fn is_failed(&self) -> bool {
        self.failed
    }

    /// `errors=remount-ro` (true, the default) or `errors=shutdown`.
    pub fn set_ro_on_error(&mut self, on: bool) {
        self.ro_on_error = on;
    }

    /// Failed, but still serving reads (`errors=remount-ro`).
    pub fn is_read_only(&self) -> bool {
        self.failed && self.ro_on_error && !self.shut
    }

    /// Queue the reads asked for; units next to each other on a disk go
    /// as one read (up to [`MERGE_MAX`] bytes): one disk I/O, not one per
    /// unit.
    fn queue_reads(&mut self) {
        // A run of units next to each other whose other copies are next
        // to each other the same way (§12): one read from any copy.
        let mut run: Option<(Loc, Alts, u64, Vec<ReadPart>)> = None;
        for (loc, len, key) in self.cache.take_wanted_with_keys() {
            let Some(part) = self.read_part(loc, len, key) else {
                continue;
            };
            // One copy alone: after another failed its check.
            if let Some(c) = self.cache.retry_source(loc) {
                if c != loc {
                    self.rq.redirect.insert(c, loc);
                }
                push_read_parts(&mut self.rq.merged, loc, len, alloc::vec![part]);
                self.queued_reads += u64::from(len);
                self.queue.push_back(IoReq::Read {
                    loc: c,
                    len,
                    alt: Alts::NONE,
                });
                continue;
            }
            let alt = self.cache.alts_of(loc);
            if let Some((start, salt, total, parts)) = run.as_mut()
                && start.disk == loc.disk
                && start.off + *total == loc.off
                && *total + u64::from(len) <= MERGE_MAX
                && salt.shifted(*total) == alt
            {
                *total += u64::from(len);
                parts.push(part);
                continue;
            }
            if let Some(r) = run.take() {
                self.push_read(r);
            }
            run = Some((loc, alt, u64::from(len), alloc::vec![part]));
        }
        if let Some(r) = run {
            self.push_read(r);
        }
    }

    fn push_read(&mut self, (loc, alt, total, parts): (Loc, Alts, u64, Vec<ReadPart>)) {
        let len = u32::try_from(total).unwrap_or(u32::MAX);
        push_read_parts(&mut self.rq.merged, loc, len, parts);
        self.queued_reads += u64::from(len);
        self.queue.push_back(IoReq::Read { loc, len, alt });
    }

    pub fn geometry(&self) -> Option<&Geometry> {
        self.geo.as_ref()
    }

    pub(super) fn geo_mut(&mut self) -> Option<&mut Geometry> {
        self.geo.as_mut()
    }

    /// Read operations that follow go through snapshot `id` (§16.1)
    /// instead of the live file system; `None` goes back to it. An id the
    /// node does not know (after taking the barrier token back) is
    /// `Stale`.
    pub fn set_view(&mut self, id: Option<u64>) {
        self.view = id;
    }

    /// The descriptor's `incompat` feature bits (§19.2).
    pub fn incompat(&self) -> u64 {
        self.desc.as_ref().map_or(0, |d| d.incompat)
    }

    /// The snapshot table is (re)read at mount once the journal is
    /// replayed.
    fn recover_snaps_pending(&self) -> bool {
        !self.recover
    }

    /// This mount's log slot.
    pub fn slot(&self) -> u16 {
        self.slot
    }

    /// Regular-file data block size (`64 KiB..=16 MiB`, §7.6).
    pub fn block_size(&self) -> u64 {
        self.geo.as_ref().map_or(0, Geometry::data_block_size)
    }

    /// System/metadata block size (`64 KiB`, §7.6), the unit of `AllocMap`
    /// and `statfs`/`pool_stats` block counts.
    pub fn sys_block_size(&self) -> u64 {
        self.geo.as_ref().map_or(0, |g| g.block_size() as u64)
    }

    /// System subblock size (`sub_size = sys_block_size >> sub_shift`, 2 KiB
    /// by default, §7.6).
    pub fn sub_size(&self) -> u64 {
        self.geo.as_ref().map_or(0, Geometry::sub_size)
    }

    /// Whether per-file-system data block CRC32C (`INCOMPAT_DATA_CSUM`, §7.6)
    /// is enabled on this file system.
    pub fn has_data_csum(&self) -> bool {
        self.desc
            .as_ref()
            .is_some_and(|d| d.incompat & tess_format::desc::features::INCOMPAT_DATA_CSUM != 0)
    }

    /// Largest file size the block map can address: every tail pointer of
    /// an inode without inline xattrs over `MAX_LEVELS` levels of indirect
    /// blocks, at most `i64::MAX` (§7.5).
    pub fn max_file_size(&self) -> u64 {
        let Some(g) = self.geo.as_ref() else {
            return 0;
        };
        let bs = g.data_block_size();
        let per = tess_format::inode::ptrs_per_ind(g.block_size()) as u64;
        let tail = tess_format::inode::tail_ptr_count(g.inode_size, 0) as u64;
        (0..tess_format::inode::MAX_LEVELS)
            .try_fold(tail, |s, _| s.checked_mul(per))
            .and_then(|blocks| blocks.checked_mul(bs))
            .map_or(i64::MAX as u64, |b| b.min(i64::MAX as u64))
    }

    // ---- mount ----------------------------------------------------------

    /// Whether this mount will not write its journal without a token granted
    /// from now on: it has not come to it yet, or has failed (§15.2).
    pub fn journal_idle(&self) -> bool {
        self.failed || matches!(self.stage, Stage::Descriptor | Stage::Tables)
    }

    /// Advance the mount; `Need` until done.
    pub fn mount(&mut self, now: Ts) -> Result<(), FsError> {
        let r = self.mount_steps(now);
        self.queue_reads();
        if matches!(r, Err(e) if e != FsError::Need && e != FsError::NeedTok) {
            self.failed = true;
        }
        r
    }

    #[inline(never)]
    fn mount_steps(&mut self, now: Ts) -> Result<(), FsError> {
        if self.failed {
            return Err(FsError::Io);
        }
        loop {
            match self.stage {
                Stage::Descriptor => self.read_descriptor()?,
                Stage::Tables => self.read_tables()?,
                Stage::Journal => {
                    // A recovery handle replays once: its retries (reading
                    // the missed-update list) must not replay again.
                    if !self.replayed {
                        self.open_journal()?;
                        self.replayed = true;
                    }
                    // Writes the node had in flight (§12.4a), and unswitched
                    // relocation blocks allocated before a crash (§7.9).
                    self.resolve_intents()?;
                    self.resolve_move_intents()?;
                    if self.recover {
                        // Images it replayed past down disks go on the
                        // slot's list, through its journal (§12.4).
                        if !self.miss.pending.is_empty() || self.cache.dirty_bytes() > 0 {
                            self.sync()?;
                        }
                        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
                        let j = self.jnl.as_mut().ok_or(FsError::Stale)?;
                        let ios = j.checkpoint(geo)?;
                        self.queue.extend(ios);
                        self.stage = Stage::Recovered;
                        return Ok(());
                    }
                }
                Stage::MarkDirty => {
                    self.set_slot_state(SlotState::Dirty, now)?;
                    self.sync()?;
                }
                Stage::Stats => {
                    if self.recover_snaps_pending() {
                        self.load_snaps()?;
                    }
                    // A statistic: read without tokens, then forget what
                    // was read untracked.
                    let locking = self.locks.is_enabled();
                    self.locks.set_enabled(false);
                    let r = self.run(|c| c.count_free());
                    self.locks.set_enabled(locking);
                    if !matches!(r, Err(FsError::Need)) {
                        self.cache.drop_clean();
                    }
                    self.counted(r?);
                    self.free_counted = Some(self.taking_disks());
                }
                Stage::Ready | Stage::Recovered => return Ok(()),
                Stage::Unmounted => return Err(FsError::Stale),
            }
            self.stage = match self.stage {
                Stage::Descriptor => Stage::Tables,
                Stage::Tables => Stage::Journal,
                Stage::Journal => Stage::MarkDirty,
                Stage::MarkDirty => Stage::Stats,
                _ => Stage::Ready,
            };
        }
    }

    /// Descriptor slots (A and B) of every disk that is not down (§7.2):
    /// the committed descriptor names its own set, so all are read. Out of
    /// line and heap-boxed per slot: descriptors are large for a kernel stack.
    #[inline(never)]
    fn gather_descriptors(&mut self) -> Result<Vec<DescReplica>, FsError> {
        let mut replicas: Vec<DescReplica> = Vec::new();
        let mut need = false;
        // Only disks that may hold it: the committed one's set, and ready
        // disks a newer one may have moved to. Not down disks (their
        // copies are skipped), nor removed ones (their NSDs may be gone).
        let cur = self.desc_disks();
        for d in self.disks.iter() {
            let status = self
                .geo
                .as_ref()
                .and_then(|g| g.disk(d.index).ok())
                .map(|g| g.status);
            let candidate = cur.contains(&d.index)
                || status.is_none_or(|s| s == tess_format::desc::DiskStatus::Ready);
            if self.alloc.is_down(d.index) || d.data_start == 0 || !candidate {
                continue;
            }
            replicas.push((d.index, [None, None]));
            let Some((_, r)) = replicas.last_mut() else {
                break;
            };
            for (slot, off) in r.iter_mut().zip([0, DESC_SLOT_B]) {
                let loc = Loc::new(d.index, d.data_start + off);
                match self.cache.get(loc, DESC_BLOCK_SIZE) {
                    Ok(b) => {
                        *slot = decode_desc_box(b, &self.fs_id);
                    }
                    Err(FsError::Need) => need = true,
                    Err(e) => return Err(e),
                }
            }
        }
        if need {
            return Err(FsError::Need);
        }
        Ok(replicas)
    }

    /// Which slot of each disk holds `desc`.
    fn active_slots(replicas: &[DescReplica], desc: &FsDescriptor) -> Vec<(u32, Option<usize>)> {
        replicas
            .iter()
            .map(|(i, r)| {
                let p = r
                    .iter()
                    .position(|d| d.as_deref().is_some_and(|d| d == desc));
                (*i, p)
            })
            .collect()
    }

    #[inline(never)]
    fn read_descriptor(&mut self) -> Result<(), FsError> {
        let replicas = self.gather_descriptors()?;
        let desc = choose_boxed_descriptor(&replicas)?;
        self.desc_active = Self::active_slots(&replicas, &desc);
        if desc.n_disks as usize != self.disks.len() {
            return Err(FsError::Inval);
        }
        self.geo = Some(Geometry {
            fs_id: desc.fs_id,
            fs_id_lo: desc.fs_id_lo(),
            block_shift: desc.sys_block_shift,
            data_block_shift: desc.effective_data_block_shift(),
            sub_shift: desc.sys_sub_shift,
            inode_size: desc.inode_size as usize,
            n_regions: desc.n_regions_meta,
            n_ino_regions: desc.n_ino_regions,
            log_slots: desc.log_slots,
            hash_salt: desc.hash_salt,
            ifile_root: desc.inode_file_root,
            // Sizes are known after the disk table is read.
            disks: self
                .disks
                .iter()
                .map(|d| Disk {
                    index: d.index,
                    data_start: d.data_start,
                    n_blocks: u64::MAX >> 20,
                    fg: 0,
                    pool: 0,
                    usage: tess_format::desc::DiskUsage::DataAndMetadata,
                    status: tess_format::desc::DiskStatus::Ready,
                    rgen: 0,
                })
                .collect(),
            repl_meta: desc.def_repl_meta.max(1),
            repl_data: desc.def_repl_data.max(1),
            max_repl_meta: desc.max_repl_meta.max(1),
            max_repl_data: desc.max_repl_data.max(1),
            log_copies: desc.effective_log_copies(),
            pools: Vec::new(),
            snap_epoch: 0,
            snap_cow: 0,
            spaces: None,
            snaps: Vec::new(),
        });
        self.desc_repl_data = desc.def_repl_data.max(1);
        self.desc_repl_meta = desc.def_repl_meta.max(1);
        self.apply_default_copies();
        self.desc = Some(desc);
        Ok(())
    }

    /// Read the committed descriptor again, past the cache (another node
    /// may have written a newer one): before writing the next generation.
    /// The caller holds the barrier in `XW`. Retried after `Need` without
    /// dropping the slots again.
    #[inline(never)]
    fn reread_descriptor(&mut self) -> Result<(), FsError> {
        if !self.desc_dropped {
            let ds: Vec<(u32, u64)> = self.disks.iter().map(|d| (d.index, d.data_start)).collect();
            for (i, s) in ds {
                self.cache
                    .forget_range(i, s, DESC_SLOT_B + DESC_BLOCK_SIZE as u64);
            }
            self.desc_dropped = true;
        }
        let replicas = self.gather_descriptors()?;
        self.desc_dropped = false;
        let desc = choose_boxed_descriptor(&replicas)?;
        if desc.desc_gen >= self.desc.as_ref().map_or(0, |d| d.desc_gen) {
            self.desc_active = Self::active_slots(&replicas, &desc);
            self.desc = Some(desc);
        }
        Ok(())
    }

    /// Re-read the descriptor of a mounted file system that has `n` disks
    /// now. Kept as it is unless the committed one is newer and names at
    /// most `n` disks (an adder writes it last).
    #[inline(never)]
    fn refresh_descriptor(&mut self, n: usize) -> Result<(), FsError> {
        let replicas = self.gather_descriptors()?;
        let Ok(desc) = choose_boxed_descriptor(&replicas) else {
            return Ok(());
        };
        let cur = self.desc.as_ref().map_or(0, |d| d.desc_gen);
        if desc.n_disks as usize > n || desc.desc_gen <= cur {
            return Ok(());
        }
        self.desc_active = Self::active_slots(&replicas, &desc);
        self.cache.set_ifile_root(None);
        let mut grown_inos = None;
        if let Some(g) = self.geo.as_mut() {
            g.ifile_root = desc.inode_file_root;
            g.max_repl_meta = desc.max_repl_meta.max(1);
            g.max_repl_data = desc.max_repl_data.max(1);
            // Slots and inode regions added while mounted (§18.3): quota
            // usage, allocation, statfs, repair and fsck cover them from
            // now on.
            g.log_slots = g.log_slots.max(desc.log_slots);
            if desc.n_ino_regions > g.n_ino_regions {
                g.n_ino_regions = desc.n_ino_regions;
                grown_inos = Some(g.n_ino_regions);
            }
        }
        if let Some(ni) = grown_inos {
            self.alloc.grow_ino_regions(ni);
        }
        self.desc_repl_meta = desc.def_repl_meta.max(1);
        self.desc_repl_data = desc.def_repl_data.max(1);
        self.apply_default_copies();
        self.desc = Some(desc);
        Ok(())
    }

    /// The blocks the descriptor names got copies added or freed (by
    /// [`Fs::repair_meta`]): write the next generation naming them.
    /// Under the barrier in `XW`.
    fn desc_names_changed(&mut self) -> Result<(), FsError> {
        use tess_format::addr::BlockPtr;
        let ptrs: [BlockPtr; 4] = self.run(|c| {
            let mut v = [BlockPtr::NULL; 4];
            for (s, ino) in v.iter_mut().zip([
                sysino::INODE_FILE,
                sysino::DISKTAB,
                sysino::POOLTAB,
                sysino::JNLTAB,
            ]) {
                *s = c.bmap(ino, 0, Create::No)?.ok_or(FsError::Corrupt)?.ptr;
            }
            Ok(v)
        })?;
        let d = self.desc.as_deref().ok_or(FsError::Stale)?;
        let have = [
            d.inode_file_root,
            d.disk_table,
            d.pool_table,
            d.journal_table,
        ];
        if have.iter().zip(&ptrs).all(|(a, b)| a.addr == b.addr) {
            self.cache.set_ifile_root(None);
            return Ok(());
        }
        // What the new descriptor names is home first.
        self.sync()?;
        self.checkpoint()?;
        self.reread_descriptor()?;
        let n = {
            let d = self.desc.as_deref_mut().ok_or(FsError::Stale)?;
            d.inode_file_root.addr = ptrs[0].addr;
            d.disk_table.addr = ptrs[1].addr;
            d.pool_table.addr = ptrs[2].addr;
            d.journal_table.addr = ptrs[3].addr;
            d.n_disks
        };
        if let Some(g) = self.geo.as_mut() {
            g.ifile_root.addr = ptrs[0].addr;
        }
        self.cache.set_ifile_root(None);
        self.write_descriptor(n, false)
    }

    /// The disks of the descriptor set (§7.2).
    pub fn desc_disks(&self) -> Vec<u32> {
        self.desc.as_ref().map_or(Vec::new(), |d| {
            let (v, n) = d.desc_set();
            v.get(..n).unwrap_or(&[]).to_vec()
        })
    }

    /// The descriptor set should move (§7.2, GPFS): a disk of it is down,
    /// a majority of it is up, and a disk that is up can take its place.
    pub fn desc_wants_move(&self) -> bool {
        let Some(geo) = self.geo.as_ref() else {
            return false;
        };
        let cur = self.desc_disks();
        let down_set = self.alloc.down_snapshot();
        let down = cur.iter().filter(|d| down_set.contains(d)).count();
        if down == 0 || 2 * (cur.len() - down) <= cur.len() {
            return false;
        }
        let new = super::geo::pick_desc_set(geo, &down_set, &cur);
        new.iter().any(|d| !cur.contains(d))
    }

    /// Move the descriptor set off the disks that are down (§7.2): under
    /// the barrier in `XW`, read the committed descriptor again and write
    /// the next generation, naming the new set, to the new set. Returns
    /// whether it moved.
    pub fn move_descriptor(&mut self) -> Result<bool, FsError> {
        self.ready()?;
        self.run(|c| {
            if c.locks.is_enabled() {
                c.need(barrier_key(), Mode::Xw)?;
            }
            Ok(())
        })?;
        self.reread_descriptor()?;
        if !self.desc_wants_move() {
            return Ok(false);
        }
        let n = self.desc.as_ref().ok_or(FsError::Stale)?.n_disks;
        self.write_descriptor(n, false)?;
        Ok(true)
    }

    /// A disk added to the file system while it is mounted can be reached
    /// now (its mount request arrived and its label was checked): it
    /// joins this mount at the next operation (§18.2).
    pub fn disk_joined(&mut self, md: MountDisk) {
        if md.index as usize == self.disks.len() + 1 {
            self.disks.push(md);
            if self.stage == Stage::Ready {
                self.reload = true;
            }
        }
    }

    /// Whether any snapshot may exist on this mount (conservative lockless
    /// check for in-place overwrite fast paths, §11.6, §16.1).
    pub fn has_snaps(&self) -> bool {
        self.has_snaps.load(Ordering::Acquire)
    }

    /// Disks this mount reaches.
    pub fn n_mount_disks(&self) -> usize {
        self.disks.len()
    }

    #[inline(never)]
    fn read_tables(&mut self) -> Result<(), FsError> {
        self.read_tables_keep(false)
    }

    /// Read the disk and pool tables; `keep`: a mounted file system
    /// re-reads them, keeping its allocation state.
    #[inline(never)]
    fn read_tables_keep(&mut self, keep: bool) -> Result<(), FsError> {
        let a = self.desc.as_ref().ok_or(FsError::Stale)?.disk_table;
        let mut geo = self.geo.clone().ok_or(FsError::Stale)?;
        let (loc, alt) = super::ptr_locs(&geo, &a)?;
        self.cache.set_alts(loc, alt);
        let trusted = self.cache.verified(loc);
        let b = self.cache.get(loc, geo.block_size())?;
        let exp = tess_format::block::Expect {
            block_type: BlockType::DiskTab,
            fs_id_lo: geo.fs_id_lo,
            owner_ino: sysino::DISKTAB,
            owner_gen: 1,
            logical: 0,
        };
        // A table this node changed is not sealed until the next commit.
        if trusted {
            tess_format::block::open_trusted(b, &exp)?;
        } else {
            tess_format::block::open(b, &exp)?;
        }
        let pl = b
            .get(tess_format::block::payload_range(geo.block_size())?)
            .ok_or(FsError::Corrupt)?;
        let mut entries: Vec<DiskEntry> = Vec::new();
        decode_table::<DiskEntry>(pl, &mut |_, e| {
            entries.push(e);
            Ok(())
        })?;
        // A mounted file system may have grown (a disk added while
        // mounted, §18.2): a disk in the table this node cannot reach yet
        // (its mount request is still on the way) joins suspended, and
        // nothing is allocated on it here until it can.
        // The disk this node is adding is in its geometry before the
        // table has it (a reload under the barrier in the middle of
        // `add_disk`, when the barrier went to another node and came
        // back): it stays as it is.
        let adding = self.adding.is_some_and(|i| i as usize == geo.disks.len())
            && entries.len() + 1 == geo.disks.len();
        if (entries.len() < geo.disks.len() && !adding)
            || (!keep && entries.len() != self.disks.len())
        {
            self.why = "the disk table has fewer disks than the mount";
            return Err(FsError::Inval);
        }
        for (i, e) in entries.iter().enumerate() {
            let md = self.disks.get(i);
            if let Some(md) = md
                && (md.index != i as u32 + 1
                    || (!self.any_member
                        && md.nsd_id != e.nsd_id
                        && e.status != tess_format::desc::DiskStatus::Removed))
            {
                return Err(FsError::Inval);
            }
            if i >= geo.disks.len() {
                geo.disks.push(Disk {
                    index: i as u32 + 1,
                    data_start: 0,
                    n_blocks: 0,
                    fg: 0,
                    pool: 0,
                    usage: e.usage,
                    status: tess_format::desc::DiskStatus::Suspended,
                    rgen: 0,
                });
            }
            let gd = geo.disks.get_mut(i).ok_or(FsError::Corrupt)?;
            gd.n_blocks = e.size_sub >> geo.sub_shift;
            gd.fg = e.fg[0];
            gd.pool = e.pool;
            gd.usage = e.usage;
            gd.rgen = e.repair_gen;
            match md {
                Some(md) => {
                    gd.data_start = md.data_start;
                    gd.status = e.status;
                }
                None => gd.status = tess_format::desc::DiskStatus::Suspended,
            }
        }
        // The pool table.
        let a = self.desc.as_ref().ok_or(FsError::Stale)?.pool_table;
        let (loc, alt) = super::ptr_locs(&geo, &a)?;
        self.cache.set_alts(loc, alt);
        let trusted = self.cache.verified(loc);
        let b = self.cache.get(loc, geo.block_size())?;
        let exp = tess_format::block::Expect {
            block_type: BlockType::PoolTab,
            fs_id_lo: geo.fs_id_lo,
            owner_ino: sysino::POOLTAB,
            owner_gen: 1,
            logical: 0,
        };
        // A table this node changed is not sealed until the next commit.
        if trusted {
            tess_format::block::open_trusted(b, &exp)?;
        } else {
            tess_format::block::open(b, &exp)?;
        }
        let pl = b
            .get(tess_format::block::payload_range(geo.block_size())?)
            .ok_or(FsError::Corrupt)?;
        let mut pools = Vec::new();
        decode_table::<tess_format::systab::PoolEntry>(pl, &mut |_, e| {
            pools.push(super::geo::Pool {
                id: e.id,
                flags: e.flags,
                name: e.name,
            });
            Ok(())
        })?;
        if pools.first().map(|p| p.id) != Some(0)
            || pools.iter().any(|p| p.id >= super::geo::MAX_POOLS)
            || geo
                .disks
                .iter()
                .any(|d| !pools.iter().any(|p| p.id == d.pool))
        {
            return Err(FsError::Corrupt);
        }
        geo.pools = pools;
        if u32::from(self.slot) >= geo.log_slots {
            return Err(FsError::Inval);
        }
        if keep {
            self.geo = Some(geo);
            return Ok(());
        }
        let down = self.alloc.down_snapshot();
        // Inserted one by one: collecting into `BTreeSet` pulls in `driftsort` (4 KiB stack frame).
        let mut rec = alloc::collections::BTreeSet::new();
        for &d in &down {
            if self.alloc.is_recovering(d) {
                rec.insert(d);
            }
        }
        *self.alloc = AllocState::new(
            geo.n_regions,
            geo.n_ino_regions,
            self.node_pos,
            self.n_nodes,
        );
        self.alloc.set_down_disks(down, rec);
        self.geo = Some(geo);
        Ok(())
    }

    fn jnltab(
        c: &mut Ctx<'_, L>,
    ) -> Result<(tess_format::addr::BlockPtr, tess_format::block::Expect), FsError> {
        let a = c
            .bmap(sysino::JNLTAB, 0, Create::No)?
            .ok_or(FsError::Corrupt)?
            .ptr;
        let g = c.inode(sysino::JNLTAB)?.generation;
        Ok((a, c.expect(BlockType::JnlTab, sysino::JNLTAB, g, 0)))
    }

    pub(super) fn slot_entry(c: &mut Ctx<'_, L>, slot: u16) -> Result<JournalSlot, FsError> {
        let (a, exp) = Self::jnltab(c)?;
        let mut found = None;
        decode_table::<JournalSlot>(c.block(&a, &exp)?, &mut |_, e| {
            if e.slot == slot {
                found = Some(e);
            }
            Ok(())
        })?;
        found.ok_or(FsError::Corrupt)
    }

    /// Log slots other than this mount's that are dirty (mounted, or
    /// crashed without recovery): an offline check must not run then.
    pub fn dirty_slots(&mut self) -> Result<Vec<u16>, FsError> {
        let own = self.slot;
        self.run(|c| {
            let (a, exp) = Self::jnltab(c)?;
            let mut v = Vec::new();
            decode_table::<JournalSlot>(c.block(&a, &exp)?, &mut |_, e| {
                if e.slot != own && e.state == SlotState::Dirty {
                    v.push(e.slot);
                }
                Ok(())
            })?;
            Ok(v)
        })
    }

    #[inline(never)]
    /// This node's journal slot and its file's blocks.
    fn journal_blocks(
        &mut self,
    ) -> Result<(JournalSlot, Vec<tess_format::addr::BlockPtr>), FsError> {
        let slot = self.slot;
        let (e, blocks, list) = self.run(|c| {
            let e = Self::slot_entry(c, slot)?;
            // The log, then the missed-update list (§12.4), kept for the
            // commits: they write it without taking tokens (a commit runs
            // inside revokes).
            let n = e.size / c.geo.block_size() as u64;
            let mut blocks = Vec::new();
            for i in 0..n {
                blocks.push(
                    c.bmap(e.journal_ino, i, Create::No)?
                        .ok_or(FsError::Corrupt)?
                        .ptr,
                );
            }
            let list = c.missed_blocks(slot, Some(n))?;
            Ok((e, blocks, list))
        })?;
        self.miss.blocks = list;
        Ok((e, blocks))
    }

    /// The journal file's blocks may have moved (a disk was emptied while
    /// mounted, §18.2): log pages go to where they are now.
    fn refresh_journal_blocks(&mut self) -> Result<(), FsError> {
        if self.jnl.is_none() {
            return Ok(());
        }
        let (_, blocks) = self.journal_blocks()?;
        if let Some(j) = self.jnl.as_mut() {
            j.set_blocks(blocks);
        }
        Ok(())
    }

    fn open_journal(&mut self) -> Result<(), FsError> {
        let slot = self.slot;
        let (entry, blocks) = self.journal_blocks()?;
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let mut j = match self.jnl.take() {
            Some(j) => j,
            None => Journal::new(slot, blocks, geo),
        };
        j.set_lazy(self.lazy_home);
        let logical = self.has_logical_log();
        j.set_logical_log(logical);
        j.set_move_intents_enabled(self.level15_allowed);
        let r = j.scan(geo, &mut self.cache, entry.state == SlotState::Dirty);
        let owners = core::mem::take(&mut j.replay_owners);
        self.jnl = Some(j);
        let replay = r?;
        // Images and logged data replayed with a copy on a down disk miss
        // it (§12.4).
        self.miss_replay(&replay, &owners);
        if !replay.is_empty() {
            self.queue.extend(replay);
            // Home locations changed under the cache.
            self.cache.drop_clean();
        }
        Ok(())
    }

    fn set_slot_state(&mut self, st: SlotState, now: Ts) -> Result<(), FsError> {
        let slot = self.slot;
        let lsn = self.jnl.as_ref().map_or(0, |j| j.next_seq());
        self.run(|c| {
            let (a, exp) = Self::jnltab(c)?;
            c.block_mut(&a, &exp, |pl| {
                let mut v: Vec<JournalSlot> = Vec::new();
                decode_table::<JournalSlot>(pl, &mut |_, e| {
                    v.push(e);
                    Ok(())
                })?;
                for e in v.iter_mut().filter(|e| e.slot == slot) {
                    e.state = st;
                    if st == SlotState::Dirty {
                        e.last_mount_ns =
                            (now.sec as u64).saturating_mul(1_000_000_000) + u64::from(now.nsec);
                    } else {
                        e.last_clean_lsn = lsn;
                    }
                }
                encode_table(pl, v.iter())?;
                Ok(())
            })
        })
    }

    // ---- operations -----------------------------------------------------

    /// Record this commit's misses in this slot's list (§12.4). Out of
    /// line: `sync` is inlined into callers (kernel stack frames).
    #[inline(never)]
    fn miss_commit(&mut self) -> Result<(), FsError> {
        // The list's own blocks are recorded by the flush itself: calling
        // miss_dirty after it left a miss pending after every commit.
        self.miss_dirty();
        self.miss_flush()
    }

    /// Queue the rewrites of bad metadata copies (§12.3). Out of line:
    /// `run` is inlined into many callers (kernel stack frames).
    #[inline(never)]
    fn queue_heals(&mut self) {
        for (loc, data) in self.cache.take_heal() {
            self.heals += 1;
            self.foreign.store(true, Ordering::Release);
            self.queue.push_back(IoReq::Write {
                loc,
                data,
                alt: Alts::NONE,
            });
        }
    }

    /// Whether this mount may run a commit-time untracked transaction now:
    /// unshared, or still holding the barrier token (including while it is
    /// being revoked, before it is dropped to `Nl`).
    pub(super) fn holds_barrier(&self) -> bool {
        !self.locks.is_enabled() || self.locks.covers_at(&barrier_key(), Mode::Ro, true)
    }

    /// [`Fs::run`] for work that must not commit first (it runs inside
    /// a commit: the missed-update list).
    pub(super) fn run_untracked<R>(
        &mut self,
        f: impl FnOnce(&mut Ctx<'_, L>) -> Result<R, FsError>,
    ) -> Result<R, FsError> {
        let folding = core::mem::replace(&mut self.folding, true);
        let r = self.run(f);
        self.folding = folding;
        r
    }

    /// Change the disk table entry of disk `index` under the barrier in
    /// `XW`, commit, and update the geometry.
    pub(super) fn change_disk_entry(
        &mut self,
        index: u32,
        f: impl Fn(&mut DiskEntry),
    ) -> Result<(), FsError> {
        let ta = self.desc.as_ref().ok_or(FsError::Stale)?.disk_table;
        let e = self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let exp = tess_format::block::Expect {
                block_type: BlockType::DiskTab,
                fs_id_lo: c.geo.fs_id_lo,
                owner_ino: sysino::DISKTAB,
                owner_gen: 1,
                logical: 0,
            };
            c.block_mut(&ta, &exp, |pl| {
                let mut v: Vec<DiskEntry> = Vec::new();
                decode_table::<DiskEntry>(pl, &mut |_, e| {
                    v.push(e);
                    Ok(())
                })?;
                let e = v.get_mut(index as usize - 1).ok_or(FsError::Corrupt)?;
                f(e);
                let e = *e;
                encode_table(pl, v.iter())?;
                Ok(e)
            })
        })?;
        self.sync()?;
        if let Some(g) = self
            .geo
            .as_mut()
            .and_then(|g| g.disks.iter_mut().find(|x| x.index == index))
        {
            g.rgen = e.repair_gen;
        }
        Ok(())
    }

    // Out of line: callers that run many operations (fsck) would add
    #[inline(never)]
    fn prepare_run(
        &mut self,
    ) -> Result<
        (
            bool,
            bool,
            Option<u16>,
            alloc::boxed::Box<super::alloc::Cursor>,
        ),
        FsError,
    > {
        let read_only = self.is_read_only();
        if self.failed && !read_only {
            return Err(FsError::Io);
        }
        // Commit before the dirty metadata could outgrow the journal: a
        // commit group holds all of it, and one too big for the journal
        // could never be written. Deferred ([`Fs::set_defer_commit`]):
        // only an operation that changes something has to wait for it,
        // below, once it is known to.
        let pressed = !read_only
            && !self.folding
            && if self.bulk && self.defer_commit {
                self.bulk_needs_sync()
            } else {
                self.needs_sync()
            };
        if pressed && !self.defer_commit {
            self.sync()?;
        }
        // Every operation of a shared mount holds the barrier token: its
        // holder in XW (snapshot, disk add/remove) has every other node
        // quiesced, synced and its cache dropped (§16.1, §18.2).
        if self.locks.is_enabled() && self.stage == Stage::Ready {
            let k = barrier_key();
            if !self.locks.covers_at(&k, Mode::Ro, self.folding) {
                self.locks.set_want(k, Mode::Ro);
                return Err(FsError::NeedTok);
            }
            if self.reload && !self.folding {
                self.reload = false;
                // The reload reads live tables (its own operations must
                // not resolve a snapshot view it has not read yet).
                let view = self.view.take();
                let r = self.reload_geometry();
                self.view = view;
                if let Err(e) = r {
                    self.reload = true;
                    self.has_snaps.store(true, Ordering::Release);
                    return Err(e);
                }
            }
        }
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let view = match self.view {
            None => None,
            Some(id) => Some(
                geo.snaps
                    .iter()
                    .find(|s| s.id == id && s.state == tess_format::systab::snap_state::VALID)
                    .map(|s| s.slot)
                    .ok_or(FsError::Stale)?,
            ),
        };
        let saved = alloc::boxed::Box::new(self.alloc.cursor());
        self.alloc.clear_segs_added();
        Ok((read_only, pressed, view, saved))
    }

    /// Non-generic transaction driver: keeps `Tx` and `alloc::Cursor` boxed and
    /// avoids monomorphising a large frame per `Fs::run` caller on the kernel stack.
    #[inline(never)]
    fn run_dyn(
        &mut self,
        f: &mut dyn FnMut(&mut Ctx<'_, L>) -> Result<(), FsError>,
    ) -> Result<(), FsError> {
        let (read_only, pressed, view, saved) = self.prepare_run()?;
        let has_fileset_links = self.has_fileset_links();
        let has_subblocks = self.has_subblocks();
        let has_dir_inline = self.has_dir_inline();
        let freeing = self.alloc.freeing();
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let alloc_seed = if self.folding {
            0
        } else {
            self.alloc.peek_pending_excl_seed()
        };
        let mut c = Ctx {
            geo,
            cache: &self.cache,
            alloc: &self.alloc,
            locks: &self.locks,
            op: None,
            folding: self.folding,
            slot: self.slot,
            view,
            snap_recs: Vec::new(),
            snap_dead: Vec::new(),
            tx: alloc::boxed::Box::default(),
            ifile_changed: false,
            repair_win: None,
            repair_next: None,
            has_fileset_links,
            has_subblocks,
            has_dir_inline,
            freeing,
            data_nospace: false,
            alloc_seed,
            dead_index: Some(&mut self.miss.dead_index),
        };
        let r = c
            .resolve_segs()
            .and_then(|()| f(&mut c))
            .and_then(|()| c.snap_flush());
        if c.data_nospace {
            self.alloc.set_data_nospace(true);
        }
        if r.is_ok() {
            c.alloc.clear_seg_wait_tried();
        }
        let mutated = !c.tx.is_empty();
        let tx = c.tx;
        let fin = match self.finish_run(tx, saved, read_only, pressed, r.err()) {
            Ok(None) => r,
            Ok(Some(e)) => Err(e),
            Err(e) => Err(e),
        };
        if fin.is_ok() && mutated && alloc_seed != 0 {
            self.alloc.consume_pending_excl_seed(alloc_seed);
        }
        if let Some(idx) = self.miss.dead_index.as_mut() {
            if fin.is_ok() {
                idx.dirty = false;
            } else if idx.dirty {
                self.miss.dead_index = None;
            }
        }
        fin
    }

    pub(super) fn run<R>(
        &mut self,
        f: impl FnOnce(&mut Ctx<'_, L>) -> Result<R, FsError>,
    ) -> Result<R, FsError> {
        let mut f = Some(f);
        let mut out = None;
        self.run_dyn(&mut |c| {
            let cb = f.take().ok_or(FsError::Corrupt)?;
            out = Some(cb(c)?);
            Ok(())
        })?;
        out.ok_or(FsError::Corrupt)
    }

    /// A transaction zeroes `len` bytes at `loc` (a block it allocated,
    /// §7.5): until that zeroing ran, the range holds what it held before
    /// the allocation, which is nothing of this file system. Units the
    /// cache has of it go (they are clean: the transaction's own are
    /// dirty), reads of it that run without the mount lock are not
    /// installed, and reads asked for or queued are dropped; the
    /// operations that want them ask again and read after the zeroing.
    #[inline(never)]
    fn forget_zeroed(&mut self, loc: Loc, len: u64) {
        self.cache.forget_range(loc.disk, loc.off, len);
        self.cache.unwant_range(loc, len);
        let end = loc.off.saturating_add(len);
        let rq = &mut self.rq;
        let mut dropped = 0u64;
        self.queue.retain(|io| {
            let IoReq::Read { loc: r, len: n, .. } = io else {
                return true;
            };
            let unit = rq.redirect.get(r).copied().unwrap_or(*r);
            let total = u64::from(*n);
            let hit = unit.disk == loc.disk && unit.off < end && unit.off + total > loc.off;
            if hit {
                pop_read_parts(&mut rq.merged, unit, *n);
                rq.redirect.remove(r);
                dropped += u64::from(*n);
            }
            !hit
        });
        self.queued_reads = self.queued_reads.saturating_sub(dropped);
    }

    // `tx` and `saved` stay boxed so `run_dyn` never unboxes them onto the kernel stack.
    #[inline(never)]
    #[allow(clippy::boxed_local)]
    fn finish_run(
        &mut self,
        mut tx: alloc::boxed::Box<Tx>,
        saved: alloc::boxed::Box<super::alloc::Cursor>,
        read_only: bool,
        pressed: bool,
        mut err: Option<FsError>,
    ) -> Result<Option<FsError>, FsError> {
        // Bad copies found and read past are rewritten with the good one
        // (§12.3), whatever became of the operation.
        if self.cache.has_heal() {
            self.queue_heals();
        }
        // Read-only after an I/O error: what would change something fails.
        if read_only && err.is_none() && !tx.is_empty() {
            err = Some(FsError::ReadOnly);
        }
        // Its changes would grow dirty metadata past the commit threshold:
        // undone, and run again after a commit, which the embedder runs
        // (or waits for) without the mount lock. An operation that
        // changed nothing is done: a getattr or a lookup never waits for
        // a commit's I/O (its data flush took 20 s after a 10 GiB
        // write, and every stat on the mount with it).
        if pressed && self.defer_commit && err.is_none() && !tx.is_empty() {
            err = Some(FsError::NeedCommit);
        }
        // Clearing `HAS_CSUM` must commit to the journal before returning write
        // targets or issuing partial-block zeroing (§7.6); wait for any open
        // async commit first so `self.sync()` below can run.
        if tx.commit_first() && self.commit_open.is_some() && err.is_none() {
            err = Some(FsError::NeedCommit);
        }
        // Below the threshold, but too big for what is dirty already.
        let adds = tx.bytes();
        let mut crowded = false;
        if let Some(j) = self.jnl.as_ref()
            && !self.folding
            && err.is_none()
            && adds > 0
        {
            let dirty = || self.cache.dirty_bytes() as u64;
            crowded = !self.room.take(adds, j.bytes(), dirty);
            if crowded {
                err = Some(FsError::NeedCommit);
            } else {
                self.room.added(adds);
            }
        }
        match err {
            None => {
                let eff = tx.apply(&self.cache);
                self.alloc.applied(&eff);
                for (loc, ino, l) in &eff.owners {
                    self.io_owner.insert(*loc, (*ino, *l));
                }
                for ino in &eff.short {
                    self.miss_on_down(*ino);
                }
                for (loc, alt, len) in eff.zero {
                    self.foreign.store(true, Ordering::Release);
                    self.forget_zeroed(loc, len);
                    self.queue.push_back(IoReq::Zero { loc, len, alt });
                }
                for c in eff.copy {
                    self.foreign.store(true, Ordering::Release);
                    self.queue.push_back(IoReq::Copy {
                        from: c.from,
                        from_alt: c.from_alt,
                        to: c.to,
                        alt: c.alt,
                        len: c.len,
                        spare: c.spare,
                    });
                }
                for (loc, alt, data) in eff.data {
                    self.foreign.store(true, Ordering::Release);
                    self.queue.push_back(IoReq::Write { loc, data, alt });
                }
                self.alloc.quarantine(&eff.freed);
                self.alloc.allocated(eff.allocated);
                self.alloc.allocated_on(&eff.allocated_disks);
                self.owes_commit |= eff.commit_first;
                if self.owes_commit && !self.folding && self.jnl.is_some() {
                    // The commit may have to read first: the operation runs
                    // again then, and changes nothing the second time.
                    self.owes_commit = false;
                    if let Err(e) = self.sync() {
                        self.owes_commit = true;
                        return Err(e);
                    }
                }
                for (loc, alt, len) in eff.post_zero {
                    self.forget_zeroed(loc, len);
                    self.queue.push_back(IoReq::Zero { loc, len, alt });
                }
            }
            Some(e) => {
                // It asked for no read inside a block it allocated (the
                // block is not its own once it is undone).
                for (loc, _, len) in &tx.zero {
                    self.cache.unwant_range(*loc, *len);
                }
                tx.discard(&self.cache);
                self.alloc.restore(*saved);
                self.alloc.rollback_segs_added(0);
                // Out of space while freed blocks wait for the commit that
                // makes their freeing durable: commit, then run again.
                let full = e == FsError::NoSpace && self.alloc.has_quarantined() && !read_only;
                if full || crowded && !self.defer_commit {
                    self.sync()?;
                    err = Some(FsError::Need);
                }
            }
        }
        self.queue_reads();
        Ok(err)
    }

    // ---- concurrent (&self) transaction engine (§11.2, §11.10) -------------

    /// Maximum optimistic concurrency retries before taking `tx_commit_sem`
    /// exclusively for one livelock-free fallback attempt.
    const MAX_OCC_RETRIES: u32 = 16;

    /// Whether foreground operations may execute concurrently on `&self` with
    /// caller-local [`OpCtx`] (true in normal `Ready` operation; false while a
    /// geometry reload, disk removal, or degraded-disk missed-update tracking
    /// requires the exclusive mount path).
    #[inline]
    pub fn can_run_concurrent(&self) -> bool {
        self.stage == Stage::Ready
            && !self.shut
            && !self.reload
            && self.removed.is_empty()
            && !self.alloc.has_down()
            && !self.owes_commit
    }

    /// Queue uncached reads collected in `op.wanted` into `op.queue`,
    /// coalescing contiguous units on the same disk (up to [`MERGE_MAX`]).
    #[inline(never)]
    fn queue_reads_in(&self, op: &mut OpCtx) {
        if op.wanted.is_empty() {
            return;
        }
        let wanted = core::mem::take(&mut op.wanted);
        let mut run: Option<(Loc, Alts, u64, Vec<ReadPart>)> = None;
        for (loc, (len, key)) in wanted {
            let Some(part) = self.read_part(loc, len, key) else {
                continue;
            };
            if let Some(c) = self.cache.retry_source(loc) {
                if c != loc {
                    op.redirect.insert(c, loc);
                }
                push_read_parts(&mut op.merged, loc, len, alloc::vec![part]);
                op.queue.push_back(IoReq::Read {
                    loc: c,
                    len,
                    alt: Alts::NONE,
                });
                continue;
            }
            let alt = self.cache.alts_of(loc);
            if let Some((start, salt, total, parts)) = run.as_mut()
                && start.disk == loc.disk
                && start.off + *total == loc.off
                && *total + u64::from(len) <= MERGE_MAX
                && salt.shifted(*total) == alt
            {
                *total += u64::from(len);
                parts.push(part);
                continue;
            }
            if let Some((rloc, ralt, rtotal, rparts)) = run.take() {
                let rlen = u32::try_from(rtotal).unwrap_or(u32::MAX);
                push_read_parts(&mut op.merged, rloc, rlen, rparts);
                op.queue.push_back(IoReq::Read {
                    loc: rloc,
                    len: rlen,
                    alt: ralt,
                });
            }
            run = Some((loc, alt, u64::from(len), alloc::vec![part]));
        }
        if let Some((rloc, ralt, rtotal, rparts)) = run {
            let rlen = u32::try_from(rtotal).unwrap_or(u32::MAX);
            push_read_parts(&mut op.merged, rloc, rlen, rparts);
            op.queue.push_back(IoReq::Read {
                loc: rloc,
                len: rlen,
                alt: ralt,
            });
        }
    }

    /// Install bytes read for an [`IoReq::Read`] popped from `op` (§11.2).
    pub fn fill_concurrent(&self, op: &mut OpCtx, loc: Loc, data: Vec<u8>) {
        let loc = op.redirect.remove(&loc).unwrap_or(loc);
        let total = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let Some(parts) = pop_read_parts(&mut op.merged, loc, total) else {
            self.cache.fill(loc, data);
            return;
        };
        if let [p] = parts.as_slice()
            && p.len as usize == data.len()
        {
            if self.part_guard_valid(p) {
                self.cache.fill_tagged(loc, data, p.tag);
            }
            return;
        }
        let mut at = 0usize;
        for p in parts {
            let n = p.len as usize;
            let Some(b) = data.get(at..at + n) else { break };
            if self.part_guard_valid(&p) {
                self.cache
                    .fill_tagged(Loc::new(loc.disk, loc.off + at as u64), b.to_vec(), p.tag);
            }
            at += n;
        }
    }

    /// Take the read at the head of `op`'s queue to run without holding any
    /// mount lock (§8.1, §11.2); complete with [`Fs::read_end_concurrent`] or
    /// abort with [`Fs::read_drop_concurrent`].
    pub fn read_begin_concurrent(&self, op: &mut OpCtx) -> Option<(OpRead, IoReq)> {
        while matches!(op.queue.front(), Some(IoReq::Read { .. })) {
            let IoReq::Read { loc, len, alt } = op.queue.pop_front()? else {
                return None;
            };
            let unit = op.redirect.remove(&loc).unwrap_or(loc);
            let parts = pop_read_parts(&mut op.merged, unit, len)
                .unwrap_or_else(|| alloc::vec![ReadPart::plain(len)]);
            if !parts.iter().any(|p| self.part_guard_valid(p)) {
                continue;
            }
            let mut locs = Vec::with_capacity(parts.len());
            let mut at = 0u64;
            for p in &parts {
                locs.push(Loc::new(unit.disk, unit.off + at));
                at += u64::from(p.len);
            }
            let start = self.cache.rd_begin(&locs);
            return Some((
                OpRead {
                    unit,
                    read: loc,
                    parts,
                    start,
                },
                IoReq::Read { loc, len, alt },
            ));
        }
        None
    }

    /// Cancel an in-flight read started by [`Fs::read_begin_concurrent`].
    pub fn read_drop_concurrent(&self, r: OpRead) {
        let mut at = 0u64;
        for p in &r.parts {
            self.cache
                .rd_end(Loc::new(r.unit.disk, r.unit.off + at), r.start);
            at += u64::from(p.len);
        }
    }

    /// Complete an in-flight read started by [`Fs::read_begin_concurrent`],
    /// dropping stale bytes if any unit changed or lost its token meanwhile.
    pub fn read_end_concurrent(&self, r: OpRead, data: Option<&[u8]>) -> ReadEnd {
        let mut all = true;
        let mut at = 0u64;
        for p in &r.parts {
            let l = Loc::new(r.unit.disk, r.unit.off + at);
            let rd_ok = self.cache.rd_end(l, r.start);
            let current = rd_ok && self.part_guard_valid(p);
            all &= current;
            if current && let Some(d) = data {
                let b = usize::try_from(at)
                    .ok()
                    .and_then(|a| d.get(a..a.checked_add(p.len as usize)?));
                match b {
                    Some(b) => self.cache.fill_tagged(l, b.to_vec(), p.tag),
                    None => all = false,
                }
            }
            at += u64::from(p.len);
        }
        match data {
            Some(_) if all => ReadEnd::Installed,
            Some(_) => ReadEnd::Stale,
            None if !all => ReadEnd::Stale,
            None if r.parts.len() == 1 && self.is_desc_slot(r.read, at) => {
                self.cache.fill(r.unit, alloc::vec![0; DESC_BLOCK_SIZE]);
                ReadEnd::Installed
            }
            None => ReadEnd::Failed,
        }
    }

    /// Non-generic concurrent transaction driver (§11.2, §11.10).
    ///
    /// Runs `f` against a private [`Tx`] overlay using caller-local [`OpCtx`],
    /// commits atomically under strictly ascending sharded bucket locks
    /// (`Tx::commit_concurrent`), retries up to [`Self::MAX_OCC_RETRIES`] on
    /// optimistic concurrency conflict, and falls back to one livelock-free
    /// attempt under `tx_commit_sem.write()`.
    #[inline(never)]
    fn run_concurrent_dyn(
        &self,
        op: &mut OpCtx,
        freeing: bool,
        bulk: bool,
        f: &mut dyn FnMut(&mut Ctx<'_, L>) -> Result<(), FsError>,
    ) -> Result<(), FsError> {
        self.ready()?;
        if self.shut {
            return Err(FsError::Io);
        }
        let read_only = self.is_read_only();
        if self.failed && !read_only {
            return Err(FsError::Io);
        }
        if self.locks.is_enabled() && !self.locks.covers(&barrier_key(), Mode::Ro) {
            op.want_tok = Some((barrier_key(), Mode::Ro));
            return Err(FsError::NeedTok);
        }
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let view = match op.view {
            None => None,
            Some(id) => Some(
                geo.snaps
                    .iter()
                    .find(|s| s.id == id && s.state == tess_format::systab::snap_state::VALID)
                    .map(|s| s.slot)
                    .ok_or(FsError::Stale)?,
            ),
        };
        let has_fileset_links = self.has_fileset_links();
        let has_subblocks = self.has_subblocks();
        let has_dir_inline = self.has_dir_inline();

        for attempt in 0..=Self::MAX_OCC_RETRIES {
            let exclusive_guard = if attempt == Self::MAX_OCC_RETRIES {
                Some(self.tx_commit_sem.write())
            } else {
                None
            };
            op.want_tok = None;
            op.wanted.clear();
            op.segs_added.clear();
            let alloc_seed = op.alloc_seed;
            let pressed = if bulk {
                self.bulk_needs_sync()
            } else {
                self.needs_sync()
            };

            let (r, mut tx, ifile_changed) = {
                let mut c = Ctx {
                    geo,
                    cache: &self.cache,
                    alloc: &self.alloc,
                    locks: &self.locks,
                    op: Some(op),
                    folding: false,
                    slot: self.slot,
                    view,
                    snap_recs: Vec::new(),
                    snap_dead: Vec::new(),
                    tx: alloc::boxed::Box::default(),
                    ifile_changed: false,
                    repair_win: None,
                    repair_next: None,
                    has_fileset_links,
                    has_subblocks,
                    has_dir_inline,
                    freeing,
                    data_nospace: false,
                    alloc_seed,
                    dead_index: None,
                };
                let r = c
                    .resolve_segs()
                    .and_then(|()| f(&mut c))
                    .and_then(|()| c.snap_flush());
                if c.data_nospace {
                    self.alloc.set_data_nospace(true);
                }
                (r, c.tx, c.ifile_changed)
            };

            let mut err = r.err();
            if read_only && err.is_none() && !tx.is_empty() {
                err = Some(FsError::ReadOnly);
            }
            if pressed && err.is_none() && !tx.is_empty() {
                err = Some(FsError::NeedCommit);
            }
            // Operations that grow `INODE_FILE`, clear `HAS_CSUM` (§7.6), or
            // queue out-of-band zeroing/COW-copy/data writes must complete
            // their disk I/O under exclusive `meta_rwsem` before any peer
            // thread, commit, or token revoke can observe the new pointer.
            if (ifile_changed
                || tx.commit_first()
                || !tx.zero.is_empty()
                || !tx.copy.is_empty()
                || !tx.data.is_empty()
                || tx.has_post_zero())
                && err.is_none()
            {
                if ifile_changed && alloc_seed != 0 {
                    self.alloc.push_pending_excl_seed(alloc_seed);
                }
                err = Some(FsError::NeedExcl);
            }
            // Others may have passed the threshold with it.
            let adds = tx.bytes();
            if let Some(j) = self.jnl.as_ref().filter(|_| err.is_none() && adds > 0)
                && !self
                    .room
                    .take(adds, j.bytes(), || self.cache.dirty_bytes() as u64)
            {
                err = Some(FsError::NeedCommit);
            }

            match err {
                None => {
                    let commit_res = if exclusive_guard.is_some() {
                        tx.commit_under_exclusive(&self.cache, &self.locks)
                    } else {
                        tx.commit_concurrent(&self.cache, &self.locks, &self.tx_commit_sem)
                    };
                    if adds > 0 && self.jnl.is_some() {
                        self.room.added(adds);
                    }
                    drop(exclusive_guard);
                    match commit_res {
                        Ok(eff) => {
                            op.seg_wait_tried.clear();
                            op.segs_added.clear();
                            self.alloc.applied(&eff);
                            for (loc, ino, l) in &eff.owners {
                                op.io_owner.insert(*loc, (*ino, *l));
                            }
                            for (loc, alt, len) in eff.zero {
                                self.cache.forget_range(loc.disk, loc.off, len);
                                self.cache.unwant_range(loc, len);
                                op.unwant_range(loc, len);
                                op.queue.push_back(IoReq::Zero { loc, len, alt });
                            }
                            for cp in eff.copy {
                                op.queue.push_back(IoReq::Copy {
                                    from: cp.from,
                                    from_alt: cp.from_alt,
                                    to: cp.to,
                                    alt: cp.alt,
                                    len: cp.len,
                                    spare: cp.spare,
                                });
                            }
                            for (loc, alt, data) in eff.data {
                                self.foreign.store(true, Ordering::Release);
                                op.queue.push_back(IoReq::Write { loc, data, alt });
                            }
                            self.alloc.quarantine(&eff.freed);
                            self.alloc.allocated(eff.allocated);
                            self.alloc.allocated_on(&eff.allocated_disks);
                            self.queue_reads_in(op);
                            return Ok(());
                        }
                        Err(CommitAbort::Conflict) => {
                            for k in op.segs_added.drain(..) {
                                self.alloc.remove_seg(&k);
                            }
                            op.retries = op.retries.saturating_add(1);
                            continue;
                        }
                        Err(CommitAbort::NeedTok(k, m)) => {
                            for k_seg in op.segs_added.drain(..) {
                                self.alloc.remove_seg(&k_seg);
                            }
                            op.want_tok = Some((k, m));
                            self.queue_reads_in(op);
                            return Err(FsError::NeedTok);
                        }
                    }
                }
                Some(e) => {
                    drop(exclusive_guard);
                    for (loc, _, len) in &tx.zero {
                        op.unwant_range(*loc, *len);
                    }
                    tx.discard(&self.cache);
                    for k in op.segs_added.drain(..) {
                        self.alloc.remove_seg(&k);
                    }
                    if e == FsError::NoSpace && self.alloc.has_quarantined() && !read_only {
                        return Err(FsError::NeedCommit);
                    }
                    self.queue_reads_in(op);
                    return Err(e);
                }
            }
        }
        Err(FsError::Stale)
    }

    /// Execute a foreground transaction concurrently on `&self` using `op` (§11.2).
    pub(super) fn run_concurrent<R>(
        &self,
        op: &mut OpCtx,
        freeing: bool,
        bulk: bool,
        mut f: impl FnMut(&mut Ctx<'_, L>) -> Result<R, FsError>,
    ) -> Result<R, FsError> {
        let mut out = None;
        self.run_concurrent_dyn(op, freeing, bulk, &mut |c| {
            out = Some(f(c)?);
            Ok(())
        })?;
        out.ok_or(FsError::Corrupt)
    }

    // ---- concurrent (&self) foreground operations (§11.2) ------------------

    /// Concurrent [`Fs::getattr`] running on `&self` with caller-local `op`.
    pub fn getattr_concurrent(&self, op: &mut OpCtx, ino: u64) -> Result<Attr, FsError> {
        self.ready()?;
        self.run_concurrent(op, false, false, |c| {
            let d = c.inode(ino)?;
            Ok(attr(ino, &d, c.geo))
        })
    }

    /// Concurrent [`Fs::getattr_for_change`] running on `&self` with caller-local `op`.
    pub fn getattr_for_change_concurrent(&self, op: &mut OpCtx, ino: u64) -> Result<Attr, FsError> {
        self.ready()?;
        self.run_concurrent(op, false, false, |c| {
            c.rec_for_change(ino)?;
            let d = c.inode(ino)?;
            Ok(attr(ino, &d, c.geo))
        })
    }

    /// Concurrent [`Fs::lookup`] running on `&self` with caller-local `op`.
    pub fn lookup_concurrent(
        &self,
        op: &mut OpCtx,
        dir: u64,
        name: &[u8],
    ) -> Result<Option<Attr>, FsError> {
        self.ready()?;
        check_name(name)?;
        self.active_ro_dir.store(dir, Ordering::Relaxed);
        self.run_concurrent(op, false, false, |c| match c.dir_lookup(dir, name)? {
            Some((ino, _)) => {
                let d = c.inode(ino).map_err(|e| {
                    if e == FsError::Stale {
                        FsError::Corrupt
                    } else {
                        e
                    }
                })?;
                Ok(Some(attr(ino, &d, c.geo)))
            }
            None => Ok(None),
        })
    }

    /// Concurrent [`Fs::lookup_ino`] running on `&self` with caller-local `op`.
    pub fn lookup_ino_concurrent(
        &self,
        op: &mut OpCtx,
        dir: u64,
        name: &[u8],
    ) -> Result<Option<u64>, FsError> {
        self.ready()?;
        check_name(name)?;
        self.run_concurrent(op, false, false, |c| {
            Ok(c.dir_lookup(dir, name)?.map(|(ino, _)| ino))
        })
    }

    /// Concurrent [`Fs::readdir`] running on `&self` with caller-local `op`.
    pub fn readdir_concurrent(
        &self,
        op: &mut OpCtx,
        dir: u64,
        pos: u64,
        max: usize,
    ) -> Result<(Vec<DirEntryOut>, bool), FsError> {
        self.ready()?;
        self.active_ro_dir.store(dir, Ordering::Relaxed);
        self.run_concurrent(op, false, false, |c| c.dir_read(dir, pos, max))
    }

    /// Concurrent [`Fs::parent`] running on `&self` with caller-local `op`.
    pub fn parent_concurrent(&self, op: &mut OpCtx, dir: u64) -> Result<u64, FsError> {
        self.ready()?;
        self.run_concurrent(op, false, false, |c| Ok(c.dir_inode(dir)?.parent_hint))
    }

    /// Concurrent [`Fs::read_inline`] running on `&self` with caller-local `op`.
    pub fn read_inline_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        out: &mut [u8],
    ) -> Result<Option<usize>, FsError> {
        self.read_inline_concurrent_gen(op, ino, 0, out)
    }

    /// [`Fs::read_inline_concurrent`] checking `expected_gen` when non-zero (§10.4).
    pub fn read_inline_concurrent_gen(
        &self,
        op: &mut OpCtx,
        ino: u64,
        expected_gen: u32,
        out: &mut [u8],
    ) -> Result<Option<usize>, FsError> {
        self.ready()?;
        self.run_concurrent(op, false, false, |c| {
            let d = c.inode_gen(ino, expected_gen)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            if d.flags & inode::iflags::INLINE_DATA == 0 {
                return Ok(None);
            }
            let bytes = inode::inline_data(c.rec(ino)?, &d)?;
            let n = bytes.len().min(out.len());
            out.get_mut(..n)
                .ok_or(FsError::Corrupt)?
                .copy_from_slice(bytes.get(..n).ok_or(FsError::Corrupt)?);
            Ok(Some(n))
        })
    }

    /// Concurrent [`Fs::write_inline`] running on `&self` with caller-local `op`.
    #[allow(clippy::too_many_arguments)]
    pub fn write_inline_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        off: u64,
        data: &[u8],
        new_size: u64,
        mtime: Option<Ts>,
        ctime: Option<Ts>,
        now: Ts,
    ) -> Result<bool, FsError> {
        self.write_inline_concurrent_gen(op, ino, 0, off, data, new_size, mtime, ctime, now)
    }

    /// [`Fs::write_inline_concurrent`] checking `expected_gen` when non-zero (§10.4).
    #[allow(clippy::too_many_arguments)]
    pub fn write_inline_concurrent_gen(
        &self,
        op: &mut OpCtx,
        ino: u64,
        expected_gen: u32,
        off: u64,
        data: &[u8],
        new_size: u64,
        mtime: Option<Ts>,
        ctime: Option<Ts>,
        now: Ts,
    ) -> Result<bool, FsError> {
        self.ready()?;
        self.run_concurrent(op, false, false, |c| {
            Self::do_write_inline(c, ino, expected_gen, off, data, new_size, mtime, ctime, now)
        })
    }

    /// Concurrent [`Fs::create`] running on `&self` with caller-local `op`.
    pub fn create_concurrent(
        &self,
        op: &mut OpCtx,
        dir: u64,
        name: &[u8],
        n: NewInode,
        now: Ts,
    ) -> Result<Attr, FsError> {
        self.ready()?;
        check_name(name)?;
        if n.mode & mode::S_IFMT == 0 {
            return Err(FsError::Inval);
        }
        let fset_name =
            if n.mode & mode::S_IFMT == mode::S_IFREG && self.policy.places_with_fileset() {
                Some(self.run_concurrent(op, false, false, |c| {
                    let fid = c.dir_inode(dir)?.fileset;
                    c.fileset_name(fid)
                })?)
            } else {
                None
            };
        let (pool, copies, fast_blocks) = self.place(name, fset_name.as_deref(), &n, now);
        let dedup = op.dedup;
        let level15 = self.level15_allowed;
        let log_blocks = self.dedup_log_blocks();
        self.run_concurrent(op, false, false, |c| {
            let a = create_in(c, dir, name, n, now, pool)?;
            if copies.is_some() || fast_blocks > 0 {
                apply_create_placement(c, a.ino, copies, fast_blocks)?;
            }
            c.record_dedup(level15, log_blocks, dedup, dir, a.ino, 0, 0)?;
            Ok(a)
        })
    }

    /// Concurrent [`Fs::create_tmp`] running on `&self` with caller-local `op`.
    pub fn create_tmp_concurrent(
        &self,
        op: &mut OpCtx,
        dir: u64,
        n: NewInode,
        now: Ts,
    ) -> Result<Attr, FsError> {
        self.ready()?;
        if n.mode & mode::S_IFMT != mode::S_IFREG {
            return Err(FsError::Inval);
        }
        self.run_concurrent(op, false, false, |c| Self::do_create_tmp(c, dir, n, now))
    }

    /// Concurrent [`Fs::unlink`] running on `&self` with caller-local `op`.
    pub fn unlink_concurrent(
        &self,
        op: &mut OpCtx,
        dir: u64,
        name: &[u8],
        rmdir: bool,
        now: Ts,
    ) -> Result<Attr, FsError> {
        self.ready()?;
        check_name(name)?;
        let dedup = op.dedup;
        let level15 = self.level15_allowed;
        let log_blocks = self.dedup_log_blocks();
        self.run_concurrent(op, true, false, |c| {
            let a = Self::do_unlink(c, dir, name, rmdir, now)?;
            c.record_dedup(level15, log_blocks, dedup, dir, a.ino, 0, 0)?;
            Ok(a)
        })
    }

    /// Concurrent [`Fs::free_inode`] running on `&self` with caller-local `op`.
    pub fn free_inode_concurrent(&self, op: &mut OpCtx, ino: u64) -> Result<(), FsError> {
        self.free_inode_concurrent_gen(op, ino, 0)
    }

    /// [`Fs::free_inode_concurrent`] checking `expected_gen` when non-zero (§10.4).
    pub fn free_inode_concurrent_gen(
        &self,
        op: &mut OpCtx,
        ino: u64,
        expected_gen: u32,
    ) -> Result<(), FsError> {
        self.ready()?;
        let unit = self.run_concurrent(op, true, false, |c| {
            Self::do_free_inode(c, ino, expected_gen)
        })?;
        if let Some(k) = unit
            && self.locks.is_enabled()
        {
            let mut shed = self.shed.lock();
            if shed.len() < SHED_MAX {
                shed.insert(k);
            }
        }
        Ok(())
    }

    /// Concurrent [`Fs::setattr`] running on `&self` with caller-local `op`.
    pub fn setattr_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        s: SetAttr,
        now: Ts,
    ) -> Result<Attr, FsError> {
        self.ready()?;
        let has_tiering = self.has_tiering();
        let heat_period_mins = self.heat_period_mins;
        let heat_loss_pct = self.heat_loss_pct;
        let freeing = s.size.is_some();
        self.run_concurrent(op, freeing, false, |c| {
            Self::do_setattr(c, ino, s, now, has_tiering, heat_period_mins, heat_loss_pct)
        })
    }

    /// Concurrent [`Fs::map_copies_bytes`] running on `&self` with caller-local `op`.
    /// Returns `(mapping, needs_write_intent)` where `needs_write_intent` is true
    /// only for in-place overwrites of replicated (`repl_data > 1`) blocks.
    #[allow(clippy::type_complexity)]
    pub fn map_copies_bytes_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        logical: u64,
        need_bytes: u32,
        how: Create,
    ) -> Result<(Option<(Loc, Alts, u32, bool)>, bool), FsError> {
        self.map_copies_bytes_concurrent_gen(op, ino, 0, logical, need_bytes, how)
    }

    /// [`Fs::map_copies_bytes_concurrent`] checking `expected_gen` when non-zero (§10.4).
    #[allow(clippy::type_complexity)]
    pub fn map_copies_bytes_concurrent_gen(
        &self,
        op: &mut OpCtx,
        ino: u64,
        expected_gen: u32,
        logical: u64,
        need_bytes: u32,
        how: Create,
    ) -> Result<(Option<(Loc, Alts, u32, bool)>, bool), FsError> {
        if !matches!(how, Create::No | Create::Data | Create::Whole) {
            return Err(FsError::Inval);
        }
        self.ready()?;
        let r = self.run_concurrent(op, false, false, |c| {
            let d = c.inode_gen(ino, expected_gen)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            let sub = c.geo.sub_size() as u32;
            match c.bmap_bytes(ino, logical, how, need_bytes)? {
                Some(m) if how == Create::Whole => {
                    let (l, a) = c.locs(&m.ptr)?;
                    let bytes = u32::from(m.ptr.nsub) * sub;
                    Ok(Some((l, a, bytes, m.unwritten)))
                }
                Some(m) if m.unwritten => Ok(None),
                Some(m) => {
                    let (l, a) = c.locs(&m.ptr)?;
                    let bytes = u32::from(m.ptr.nsub) * sub;
                    Ok(Some((l, a, bytes, m.new)))
                }
                None => Ok(None),
            }
        })?;
        let needs_intent = how != Create::No
            && r.as_ref()
                .is_some_and(|(_, a, _, flag)| !a.is_none() && !(how == Create::Whole && *flag));
        Ok((r, needs_intent))
    }

    /// Concurrent [`Fs::map_whole_range_copies`] running on `&self` with caller-local `op`.
    /// Returns `(blocks, intent_logicals)` where `intent_logicals` lists overwritten
    /// replicated logical blocks needing [`Fs::note_write_intents`] before data I/O.
    #[allow(clippy::type_complexity)]
    pub fn map_whole_range_copies_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        first: u64,
        n: u32,
        intents: bool,
    ) -> Result<(Vec<(Loc, Alts, bool)>, Vec<u64>), FsError> {
        self.map_whole_range_copies_concurrent_gen(op, ino, 0, first, n, intents)
    }

    /// [`Fs::map_whole_range_copies_concurrent`] checking `expected_gen` when non-zero (§10.4).
    #[allow(clippy::type_complexity)]
    pub fn map_whole_range_copies_concurrent_gen(
        &self,
        op: &mut OpCtx,
        ino: u64,
        expected_gen: u32,
        first: u64,
        n: u32,
        intents: bool,
    ) -> Result<(Vec<(Loc, Alts, bool)>, Vec<u64>), FsError> {
        let (v, over) =
            self.map_range_tail_copies_concurrent_gen(op, ino, expected_gen, first, n, 0, intents)?;
        Ok((v.into_iter().map(|(l, a, _, u)| (l, a, u)).collect(), over))
    }

    /// Concurrent range map of `first..first + n` whole blocks, with an
    /// optional trailing tail subblock (`tail_bytes > 0` for the final block
    /// `first + n - 1`, §11.4). Returns `((loc, alts, bytes, unwritten),
    /// intent_logicals)`.
    #[allow(clippy::type_complexity, clippy::too_many_arguments)]
    pub fn map_range_tail_copies_concurrent_gen(
        &self,
        op: &mut OpCtx,
        ino: u64,
        expected_gen: u32,
        first: u64,
        n: u32,
        tail_bytes: u32,
        intents: bool,
    ) -> Result<(Vec<(Loc, Alts, u32, bool)>, Vec<u64>), FsError> {
        self.ready()?;
        let bulk = n >= BULK_MAP_BLOCKS;
        let last = first.saturating_add(u64::from(n.saturating_sub(1)));
        let out = self.run_concurrent(op, false, bulk, |c| {
            let d = c.inode_gen(ino, expected_gen)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            let bs = c.geo.data_block_size() as u32;
            let sub = c.geo.sub_size() as u32;
            let mut out = Vec::new();
            for b in first..first.saturating_add(u64::from(n)) {
                let m = if tail_bytes > 0 && b == last {
                    c.bmap_bytes(ino, b, Create::Whole, tail_bytes)?
                        .ok_or(FsError::Io)?
                } else {
                    c.bmap(ino, b, Create::Whole)?.ok_or(FsError::Io)?
                };
                let (l, a) = c.locs(&m.ptr)?;
                let bytes = if tail_bytes > 0 && b == last {
                    u32::from(m.ptr.nsub) * sub
                } else {
                    bs
                };
                out.push((l, a, bytes, m.unwritten));
            }
            Ok(out)
        })?;
        let over: Vec<u64> = if intents {
            out.iter()
                .zip(first..)
                .filter(|((_, a, _, unwritten), _)| !a.is_none() && !*unwritten)
                .map(|(_, b)| b)
                .collect()
        } else {
            Vec::new()
        };
        Ok((out, over))
    }

    /// Concurrent [`Fs::written_range`] running on `&self` with caller-local `op`.
    pub fn written_range_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        first: u64,
        n: u32,
    ) -> Result<(), FsError> {
        self.written_range_concurrent_gen(op, ino, 0, first, n)
    }

    /// [`Fs::written_range_concurrent`] checking `expected_gen` when non-zero (§10.4).
    pub fn written_range_concurrent_gen(
        &self,
        op: &mut OpCtx,
        ino: u64,
        expected_gen: u32,
        first: u64,
        n: u32,
    ) -> Result<(), FsError> {
        self.ready()?;
        self.run_concurrent(op, false, false, |c| {
            c.inode_gen(ino, expected_gen)?;
            for b in first..first.saturating_add(u64::from(n)) {
                if let Some(m) = c.bmap(ino, b, Create::No)?
                    && m.unwritten
                {
                    c.bmap(ino, b, Create::Meta)?;
                }
            }
            Ok(())
        })
    }

    /// Concurrent [`Fs::written`] running on `&self` with caller-local `op`.
    pub fn written_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        logical: u64,
    ) -> Result<(), FsError> {
        self.written_concurrent_gen(op, ino, 0, logical)
    }

    /// [`Fs::written_concurrent`] checking `expected_gen` when non-zero (§10.4).
    pub fn written_concurrent_gen(
        &self,
        op: &mut OpCtx,
        ino: u64,
        expected_gen: u32,
        logical: u64,
    ) -> Result<(), FsError> {
        self.ready()?;
        self.run_concurrent(op, false, false, |c| {
            c.inode_gen(ino, expected_gen)?;
            if let Some(m) = c.bmap(ino, logical, Create::No)?
                && m.unwritten
            {
                c.bmap(ino, logical, Create::Meta)?;
            }
            Ok(())
        })
    }

    /// Concurrent [`Fs::written_csum`] running on `&self` with caller-local `op`.
    pub fn written_csum_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        logical: u64,
        csum: u32,
    ) -> Result<(), FsError> {
        self.written_csum_concurrent_gen(op, ino, 0, logical, csum)
    }

    /// [`Fs::written_csum_concurrent`] checking `expected_gen` when non-zero (§10.4).
    pub fn written_csum_concurrent_gen(
        &self,
        op: &mut OpCtx,
        ino: u64,
        expected_gen: u32,
        logical: u64,
        csum: u32,
    ) -> Result<(), FsError> {
        self.ready()?;
        let store = self.has_data_csum();
        self.run_concurrent(op, false, false, |c| {
            c.inode_gen(ino, expected_gen)?;
            if let Some(m) = c.bmap(ino, logical, Create::No)?
                && m.unwritten
            {
                c.bmap(ino, logical, Create::Meta)?;
                if store {
                    c.remap(ino, logical, |p| {
                        let mut n = *p;
                        n.set_data_csum(csum);
                        Ok(n)
                    })?;
                }
            }
            Ok(())
        })
    }

    /// Concurrent [`Fs::written_range_csum`] running on `&self` with caller-local `op`.
    pub fn written_range_csum_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        first: u64,
        csums: &[u32],
    ) -> Result<(), FsError> {
        self.written_range_csum_concurrent_gen(op, ino, 0, first, csums)
    }

    /// [`Fs::written_range_csum_concurrent`] checking `expected_gen` when non-zero (§10.4).
    pub fn written_range_csum_concurrent_gen(
        &self,
        op: &mut OpCtx,
        ino: u64,
        expected_gen: u32,
        first: u64,
        csums: &[u32],
    ) -> Result<(), FsError> {
        self.ready()?;
        let store = self.has_data_csum();
        self.run_concurrent(op, false, false, |c| {
            c.inode_gen(ino, expected_gen)?;
            let d_sub = c.geo.data_block_sys_subs();
            for (i, &csum) in csums.iter().enumerate() {
                let b = first.saturating_add(i as u64);
                if let Some(m) = c.bmap(ino, b, Create::No)?
                    && m.unwritten
                {
                    c.bmap(ino, b, Create::Meta)?;
                    if store && m.ptr.nsub == d_sub {
                        c.remap(ino, b, |p| {
                            let mut n = *p;
                            n.set_data_csum(csum);
                            Ok(n)
                        })?;
                    }
                }
            }
            Ok(())
        })
    }

    /// Concurrent [`Fs::clear_data_csum`] running on `&self` with caller-local `op`.
    pub fn clear_data_csum_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        first: u64,
        n: u32,
    ) -> Result<bool, FsError> {
        self.ready()?;
        if !self.has_data_csum() {
            return Ok(false);
        }
        self.run_concurrent(op, false, false, |c| {
            let mut cleared = false;
            for b in first..first.saturating_add(u64::from(n)) {
                if let Some(m) = c.bmap(ino, b, Create::No)?
                    && m.ptr.flags & tess_format::addr::ptr_flags::HAS_CSUM != 0
                {
                    c.remap(ino, b, |p| {
                        let mut q = *p;
                        q.clear_data_csum();
                        Ok(q)
                    })?;
                    c.tx.x().commit_first = true;
                    cleared = true;
                }
            }
            Ok(cleared)
        })
    }

    /// Concurrent [`Fs::data_block_csum`] running on `&self` with caller-local `op`.
    pub fn data_block_csum_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        logical: u64,
    ) -> Result<Option<u32>, FsError> {
        self.ready()?;
        if !self.has_data_csum() {
            return Ok(None);
        }
        self.run_concurrent(op, false, false, |c| {
            Ok(c.bmap(ino, logical, Create::No)?
                .and_then(|m| m.ptr.data_csum()))
        })
    }

    pub(super) fn ready(&self) -> Result<(), FsError> {
        if self.stage == Stage::Ready {
            Ok(())
        } else {
            Err(FsError::Stale)
        }
    }

    pub fn getattr(&mut self, ino: u64) -> Result<Attr, FsError> {
        self.ready()?;
        self.run(|c| {
            let d = c.inode(ino)?;
            Ok(attr(ino, &d, c.geo))
        })
    }

    /// [`Fs::getattr`] of an inode the caller is about to change (the
    /// reaper's check before [`Fs::free_inode`]): its record unit is taken
    /// in XW at once, not in RO then XW.
    pub fn getattr_for_change(&mut self, ino: u64) -> Result<Attr, FsError> {
        self.ready()?;
        self.run(|c| {
            c.rec_for_change(ino)?;
            let d = c.inode(ino)?;
            Ok(attr(ino, &d, c.geo))
        })
    }

    pub fn lookup(&mut self, dir: u64, name: &[u8]) -> Result<Option<Attr>, FsError> {
        self.ready()?;
        check_name(name)?;
        self.active_ro_dir.store(dir, Ordering::Relaxed);
        self.run(|c| match c.dir_lookup(dir, name)? {
            Some((ino, _)) => {
                let d = c.inode(ino).map_err(|e| {
                    if e == FsError::Stale {
                        FsError::Corrupt
                    } else {
                        e
                    }
                })?;
                Ok(Some(attr(ino, &d, c.geo)))
            }
            None => Ok(None),
        })
    }

    /// The inode number `name` in `dir` links to, read from the directory
    /// alone (no token on the inode's record).
    pub fn lookup_ino(&mut self, dir: u64, name: &[u8]) -> Result<Option<u64>, FsError> {
        self.ready()?;
        check_name(name)?;
        self.run(|c| Ok(c.dir_lookup(dir, name)?.map(|(ino, _)| ino)))
    }

    /// Create a file, directory or special file `name` in `dir`.
    pub fn create(&mut self, dir: u64, name: &[u8], n: NewInode, now: Ts) -> Result<Attr, FsError> {
        self.ready()?;
        check_name(name)?;
        if n.mode & mode::S_IFMT == 0 {
            return Err(FsError::Inval);
        }
        let fset_name =
            if n.mode & mode::S_IFMT == mode::S_IFREG && self.policy.places_with_fileset() {
                Some(self.run(|c| {
                    let fid = c.dir_inode(dir)?.fileset;
                    c.fileset_name(fid)
                })?)
            } else {
                None
            };
        let (pool, copies, fast_blocks) = self.place(name, fset_name.as_deref(), &n, now);
        self.ino_slot = n.for_slot;
        let dedup = self.miss.pending_dedup;
        let level15 = self.level15_allowed;
        let log_blocks = self.dedup_log_blocks();
        let a = self.run(|c| {
            let a = create_in(c, dir, name, n, now, pool)?;
            if copies.is_some() || fast_blocks > 0 {
                apply_create_placement(c, a.ino, copies, fast_blocks)?;
            }
            c.record_dedup(level15, log_blocks, dedup, dir, a.ino, 0, 0)?;
            Ok(a)
        })?;
        self.miss.pending_dedup = None;
        Ok(a)
    }

    /// Install the placement rules of the configuration (§17.2). Rules
    /// naming a pool this file system does not have are skipped at
    /// create.
    pub fn set_policy(&mut self, p: crate::policy::Policy) {
        *self.policy = p;
    }

    /// Whether the cluster's committed feature level allows `INCOMPAT_TIERING` (§18.4).
    pub fn set_tiering_allowed(&mut self, on: bool) {
        self.tiering_allowed = on;
    }

    /// Whether the cluster's committed feature level allows `INCOMPAT_FILESET_LINKS` (§18.4).
    pub fn set_fileset_links_allowed(&mut self, on: bool) {
        self.fileset_links_allowed = on;
    }

    /// Whether `INCOMPAT_FILESET_LINKS` is active on this file system's descriptor.
    pub fn has_fileset_links(&self) -> bool {
        let bit = tess_format::desc::features::INCOMPAT_FILESET_LINKS;
        self.desc.as_ref().is_some_and(|d| d.incompat & bit != 0)
    }

    /// Set `INCOMPAT_FILESET_LINKS` on the descriptor under the barrier (§18.4).
    pub(super) fn need_fileset_links(&mut self) -> Result<(), FsError> {
        if !self.fileset_links_allowed {
            return Err(FsError::Inval);
        }
        self.need_incompat(tess_format::desc::features::INCOMPAT_FILESET_LINKS)
    }

    /// Configure `FILE_HEAT` tracking (`fileHeatPeriodMinutes`, `fileHeatLossPercent`, §17.4).
    pub fn set_file_heat(&mut self, period_mins: u32, loss_pct: u8) {
        self.heat_period_mins = period_mins;
        self.heat_loss_pct = if loss_pct == 0 { 10 } else { loss_pct.min(99) };
    }

    /// `FILE_HEAT` tracking period in minutes (`0`: off).
    pub fn file_heat_period_mins(&self) -> u32 {
        self.heat_period_mins
    }

    /// Whether `INCOMPAT_TIERING` is active on this file system's descriptor.
    pub fn has_tiering(&self) -> bool {
        let bit = tess_format::desc::features::INCOMPAT_TIERING;
        self.desc.as_ref().is_some_and(|d| d.incompat & bit != 0)
    }

    /// Whether `MOUNT_PREPARE` enabled `FILE_HEAT` or `FAST_TIER_RANGE` on a
    /// file system whose descriptor does not yet carry `INCOMPAT_TIERING`.
    pub fn wants_tiering(&self) -> bool {
        self.tiering_allowed
            && !self.has_tiering()
            && !self.is_read_only()
            && (self.heat_period_mins > 0
                || self
                    .policy
                    .rules
                    .iter()
                    .any(|r| r.fast_tier_range.is_some_and(|b| b > 0)))
    }

    /// Set `INCOMPAT_TIERING` on the descriptor under the barrier (§18.4).
    pub fn enable_tiering(&mut self) -> Result<(), FsError> {
        self.ready()?;
        if !self.tiering_allowed {
            return Err(FsError::Inval);
        }
        if self.has_tiering() {
            return Ok(());
        }
        self.run(|c| c.need(barrier_key(), Mode::Xw))?;
        self.need_incompat(tess_format::desc::features::INCOMPAT_TIERING)
    }

    /// Whether the cluster's committed feature level allows `INCOMPAT_SUBBLOCKS` (§18.4).
    pub fn set_subblocks_allowed(&mut self, on: bool) {
        self.subblocks_allowed = on;
    }

    /// Whether `INCOMPAT_SUBBLOCKS` is active on this file system's descriptor.
    pub fn has_subblocks(&self) -> bool {
        let bit = tess_format::desc::features::INCOMPAT_SUBBLOCKS;
        self.desc.as_ref().is_some_and(|d| d.incompat & bit != 0)
    }

    /// Whether `INCOMPAT_SUBBLOCKS` should be enabled on this mounted file system.
    pub fn wants_subblocks(&self) -> bool {
        self.subblocks_allowed && !self.has_subblocks() && !self.is_read_only()
    }

    /// Set `INCOMPAT_SUBBLOCKS` on the descriptor under the barrier (§18.4).
    pub fn enable_subblocks(&mut self) -> Result<(), FsError> {
        self.ready()?;
        if !self.subblocks_allowed {
            return Err(FsError::Inval);
        }
        if self.has_subblocks() {
            return Ok(());
        }
        self.run(|c| c.need(barrier_key(), Mode::Xw))?;
        self.need_incompat(tess_format::desc::features::INCOMPAT_SUBBLOCKS)
    }

    /// Whether the cluster's committed feature level allows `INCOMPAT_DIR_INLINE` (§18.4).
    pub fn set_dir_inline_allowed(&mut self, on: bool) {
        self.dir_inline_allowed = on;
    }

    /// Whether `INCOMPAT_DIR_INLINE` is active on this file system's descriptor.
    pub fn has_dir_inline(&self) -> bool {
        let bit = tess_format::desc::features::INCOMPAT_DIR_INLINE;
        self.desc.as_ref().is_some_and(|d| d.incompat & bit != 0)
    }

    /// Whether `INCOMPAT_DIR_INLINE` should be enabled on this mounted file system.
    pub fn wants_dir_inline(&self) -> bool {
        self.dir_inline_allowed && !self.has_dir_inline() && !self.is_read_only()
    }

    /// Set `INCOMPAT_DIR_INLINE` on the descriptor under the barrier (§18.4).
    pub fn enable_dir_inline(&mut self) -> Result<(), FsError> {
        self.ready()?;
        if !self.dir_inline_allowed {
            return Err(FsError::Inval);
        }
        if self.has_dir_inline() {
            return Ok(());
        }
        self.run(|c| c.need(barrier_key(), Mode::Xw))?;
        self.need_incompat(tess_format::desc::features::INCOMPAT_DIR_INLINE)
    }

    /// Whether the cluster's committed feature level allows `INCOMPAT_LOGICAL_LOG` (§8.1, §18.4).
    pub fn set_logical_log_allowed(&mut self, on: bool) {
        self.logical_log_allowed = on;
    }

    /// Whether the cluster's committed feature level is >= 15 (`MoveIntent`,
    /// `DirDedup`, §7.9, §9.8, §18.4).
    pub fn set_level15_allowed(&mut self, on: bool) {
        self.level15_allowed = on;
        if let Some(j) = self.jnl.as_mut() {
            j.set_move_intents_enabled(on);
        }
    }

    /// Attach (or clear) a pending forwarded `DirOp` idempotency tag for the
    /// next exclusive `&mut Fs` mutating namespace operation (§9.8).
    pub fn set_pending_dedup(&mut self, tag: Option<super::opctx::DirDedupTag>) {
        self.miss.pending_dedup = tag;
    }

    pub(super) fn dedup_log_blocks(&self) -> Option<u64> {
        self.jnl
            .as_ref()
            .zip(self.geo.as_ref())
            .map(|(j, g)| j.bytes() / g.block_size() as u64)
    }

    /// Whether `INCOMPAT_LOGICAL_LOG` is active on this file system's descriptor.
    pub fn has_logical_log(&self) -> bool {
        let bit = tess_format::desc::features::INCOMPAT_LOGICAL_LOG;
        self.desc.as_ref().is_some_and(|d| d.incompat & bit != 0)
    }

    /// Whether `INCOMPAT_LOGICAL_LOG` should be enabled on this mounted file system.
    pub fn wants_logical_log(&self) -> bool {
        self.logical_log_allowed && !self.has_logical_log() && !self.is_read_only()
    }

    /// Set `INCOMPAT_LOGICAL_LOG` on the descriptor under the barrier (§8.1, §18.4).
    pub fn enable_logical_log(&mut self) -> Result<(), FsError> {
        self.ready()?;
        if !self.logical_log_allowed {
            return Err(FsError::Inval);
        }
        if self.has_logical_log() {
            if let Some(j) = self.jnl.as_mut() {
                j.set_logical_log(true);
            }
            return Ok(());
        }
        self.run(|c| c.need(barrier_key(), Mode::Xw))?;
        self.need_incompat(tess_format::desc::features::INCOMPAT_LOGICAL_LOG)?;
        if let Some(j) = self.jnl.as_mut() {
            j.set_logical_log(true);
        }
        Ok(())
    }

    /// Compact a single-block (`depth = 0`) user directory into `INLINE_DATA`
    /// when its entries fit in the inode tail (`restripe`, §7.5, §7.8, §18.2).
    #[inline(never)]
    pub fn compact_dir_inline(&mut self, dir: u64, now: Ts) -> Result<bool, FsError> {
        self.ready()?;
        self.freeing(|f| {
            f.run(|c| {
                if !c.has_dir_inline || dir < super::geo::sysino::FIRST_USER {
                    return Ok(false);
                }
                let d = c.inode(dir)?;
                if !d.is_dir()
                    || d.nlink == 0
                    || d.flags & inode::iflags::INLINE_DATA != 0
                    || d.levels != 0
                    || d.dir_max_depth != 0
                {
                    return Ok(false);
                }
                c.need(TokenKey::InodeObj { ino: dir }, Mode::Xw)?;
                c.rec_for_change(dir)?;
                if c.next_mapped(dir, 1)?.is_some() {
                    return Ok(false);
                }
                let cap = inode::inline_capacity(c.geo.inode_size, d.xattr_len);
                let mut packed = alloc::vec![0u8; cap];
                let used = match c.bmap(dir, 0, Create::No)? {
                    None => 0usize,
                    Some(m) => {
                        let exp =
                            c.expect(tess_format::block::BlockType::Dir, dir, d.generation, 0);
                        let (level, pl) = c.block_level(&m.ptr, &exp)?;
                        if level != 0 {
                            return Ok(false);
                        }
                        let blk = tess_format::dir::DirBlockRef::new(pl)?;
                        let Some(sz) =
                            tess_format::dir::InlineDir::pack_from_block(&blk, &mut packed)?
                        else {
                            return Ok(false);
                        };
                        sz
                    }
                };
                c.truncate_blocks(dir, 0)?;
                let mut d2 = c.inode(dir)?;
                let cap2 = inode::inline_capacity(c.geo.inode_size, d2.xattr_len);
                if used > cap2 {
                    return Err(FsError::Corrupt);
                }
                d2.flags |= inode::iflags::INLINE_DATA;
                d2.levels = 0;
                d2.dir_max_depth = 0;
                d2.size = used as u64;
                d2.ctime = super::mono_ctime(d2.ctime, now);
                d2.change_count += 1;
                c.put_inode(dir, &d2)?;
                let rec = c.rec_mut(dir)?;
                let tail = inode::tail_mut(rec)?;
                let area = tail.get_mut(..cap2).ok_or(FsError::Corrupt)?;
                area.fill(0);
                area.get_mut(..used)
                    .ok_or(FsError::Corrupt)?
                    .copy_from_slice(packed.get(..used).ok_or(FsError::Corrupt)?);
                inode::reseal_record(rec)?;
                Ok(true)
            })
        })
    }

    /// Read inline bytes of an `INLINE_DATA` regular file (`None`: block-mapped).
    pub fn read_inline(&mut self, ino: u64, out: &mut [u8]) -> Result<Option<usize>, FsError> {
        self.read_inline_gen(ino, 0, out)
    }

    /// [`Fs::read_inline`] checking `expected_gen` when non-zero (§10.4).
    pub fn read_inline_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        out: &mut [u8],
    ) -> Result<Option<usize>, FsError> {
        self.ready()?;
        self.run(|c| {
            let d = c.inode_gen(ino, expected_gen)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            if d.flags & inode::iflags::INLINE_DATA == 0 {
                return Ok(None);
            }
            let bytes = inode::inline_data(c.rec(ino)?, &d)?;
            let n = bytes.len().min(out.len());
            out.get_mut(..n)
                .ok_or(FsError::Corrupt)?
                .copy_from_slice(bytes.get(..n).ok_or(FsError::Corrupt)?);
            Ok(Some(n))
        })
    }

    // ---- concurrent shared-read (&self) fast paths (§11.2) -----------------

    #[inline]
    fn ro_ready(&self) -> Option<&Geometry> {
        if self.stage != Stage::Ready
            || self.reload
            || self.failed
            || self.view.is_some()
            || self.cache.has_retry()
        {
            return None;
        }
        if self.locks.is_enabled() && !self.locks.covers_at(&barrier_key(), Mode::Ro, false) {
            return None;
        }
        self.geo.as_ref()
    }

    #[inline]
    fn ro_covers(&self, key: TokenKey) -> bool {
        !self.locks.is_enabled() || self.locks.covers_at(&key, Mode::Ro, false)
    }

    /// Execute `f` with the cached inode record of `ino` under a single cache
    /// bucket lock (zero-copy fast path for concurrent `&Fs` reads, §11.2).
    fn with_ro_rec<R>(
        &self,
        geo: &Geometry,
        ino: u64,
        f: impl FnOnce(&[u8]) -> Option<Result<R, FsError>>,
    ) -> Option<Result<R, FsError>> {
        let isz = geo.inode_size as u64;
        if ino == 0 || ino >= geo.max_ino() {
            return Some(Err(FsError::Stale));
        }
        let ipb = geo.inodes_per_block();
        let lb = ino / ipb;
        let block = if ino < ipb {
            self.cache.ifile_root().unwrap_or(geo.ifile_root)
        } else {
            if !self.ro_covers(TokenKey::InodeObj {
                ino: sysino::INODE_FILE,
            }) {
                return None;
            }
            self.cache.ifile_get(lb)?
        };
        if !self.ro_covers(TokenKey::InodeRec {
            unit: geo.rec_unit(ino),
        }) {
            return None;
        }
        let byte = (ino % ipb) * isz;
        let sub = geo.sub_size();
        let (base, _) = super::ptr_locs(geo, &block).ok()?;
        let at = byte / sub * sub;
        let loc = Loc::new(base.disk, base.off + at);
        let off = (byte % sub) as usize;
        self.cache.with_ro(loc, sub as usize, |unit| {
            let rec = unit.get(off..off + geo.inode_size)?;
            f(rec)
        })?
    }

    fn ro_inode(&self, geo: &Geometry, ino: u64) -> Option<Result<DiskInode, FsError>> {
        self.with_ro_rec(geo, ino, |rec| match inode::read_record(rec, ino) {
            Ok(Some(d)) if !d.is_free() => Some(Ok(d)),
            Ok(_) => Some(Err(FsError::Stale)),
            Err(_) => None,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn ro_bmap_from_ptr(
        &self,
        geo: &Geometry,
        ino: u64,
        d: &DiskInode,
        tslot: usize,
        mut ptr: tess_format::addr::BlockPtr,
        path: &[usize; 5],
        n: usize,
    ) -> Option<Result<Option<(tess_format::addr::BlockPtr, bool)>, FsError>> {
        if ptr.is_hole() {
            return Some(Ok(None));
        }
        if n > 1 && !self.ro_covers(TokenKey::InodeObj { ino }) {
            return None;
        }
        let per = inode::ptrs_per_ind(geo.block_size());
        let bs = geo.block_size();
        let pl_range = tess_format::block::payload_range(bs).ok()?;
        let mut span = 1u64;
        for _ in 0..d.levels {
            span = span.checked_mul(per as u64)?;
        }
        let mut first = (tslot as u64).checked_mul(span)?;
        for depth in 1..n {
            let level = d.levels.checked_sub(depth as u8 - 1)?;
            let (loc, _) = super::ptr_locs(geo, &ptr).ok()?;
            let exp = tess_format::block::Expect {
                block_type: BlockType::Ind,
                fs_id_lo: geo.fs_id_lo,
                owner_ino: ino,
                owner_gen: d.generation,
                logical: super::bmap::ind_logical(first, level),
            };
            let slot = *path.get(depth)?;
            let off = slot * <tess_format::addr::BlockPtr as tess_format::Fixed>::SIZE;
            ptr = self.cache.with_verified_ro(loc, bs, |blk| {
                if tess_format::block::open_trusted(blk, &exp).is_err() {
                    return None;
                }
                let pl = blk.get(pl_range.clone())?;
                <tess_format::addr::BlockPtr as tess_format::Fixed>::from_bytes(
                    pl.get(off..off + <tess_format::addr::BlockPtr as tess_format::Fixed>::SIZE)?,
                )
                .ok()
            })??;
            if ptr.is_hole() {
                return Some(Ok(None));
            }
            span /= per as u64;
            first += (slot as u64) * span;
        }
        let unw = ptr.flags & tess_format::addr::ptr_flags::UNWRITTEN != 0;
        Some(Ok(Some((ptr, unw))))
    }

    fn ro_bmap_rec(
        &self,
        geo: &Geometry,
        ino: u64,
        d: &DiskInode,
        rec: &[u8],
        logical: u64,
    ) -> Option<Result<Option<(tess_format::addr::BlockPtr, bool)>, FsError>> {
        if d.flags & inode::iflags::INLINE_DATA != 0 {
            return Some(Ok(None));
        }
        let per = inode::ptrs_per_ind(geo.block_size());
        let tail_n = inode::tail_ptr_count(geo.inode_size, d.xattr_len);
        let (path, n) = match inode::ptr_path(logical, d.levels, tail_n, per) {
            Some(p) => p,
            None => return Some(Ok(None)),
        };
        let tslot = *path.first()?;
        let tail = inode::tail(rec).ok()?;
        let toff = tslot * <tess_format::addr::BlockPtr as tess_format::Fixed>::SIZE;
        let ptr = <tess_format::addr::BlockPtr as tess_format::Fixed>::from_bytes(
            tail.get(toff..toff + <tess_format::addr::BlockPtr as tess_format::Fixed>::SIZE)?,
        )
        .ok()?;
        self.ro_bmap_from_ptr(geo, ino, d, tslot, ptr, &path, n)
    }

    /// Lock-shared `&self` fast path for [`Fs::getattr`] (§11.2).
    #[inline(never)]
    pub fn try_getattr_ro(&self, ino: u64) -> Option<Result<Attr, FsError>> {
        let geo = self.ro_ready()?;
        let d = match self.ro_inode(geo, ino)? {
            Ok(d) => d,
            Err(e) => return Some(Err(e)),
        };
        Some(Ok(attr(ino, &d, geo)))
    }

    /// Lock-shared `&self` fast path for [`Fs::read_inline`] (§11.2).
    pub fn try_read_inline_ro(
        &self,
        ino: u64,
        out: &mut [u8],
    ) -> Option<Result<Option<usize>, FsError>> {
        self.try_read_inline_ro_gen(ino, 0, out)
    }

    /// [`Fs::try_read_inline_ro`] checking `expected_gen` when non-zero (§10.4).
    #[inline(never)]
    pub fn try_read_inline_ro_gen(
        &self,
        ino: u64,
        expected_gen: u32,
        out: &mut [u8],
    ) -> Option<Result<Option<usize>, FsError>> {
        let geo = self.ro_ready()?;
        self.with_ro_rec(geo, ino, |rec| {
            let d = match inode::read_record(rec, ino) {
                Ok(Some(d)) if !d.is_free() => d,
                Ok(_) => return Some(Err(FsError::Stale)),
                Err(_) => return None,
            };
            if !crate::reuse::is_current(expected_gen, d.generation) {
                return Some(Err(FsError::Stale));
            }
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Some(Err(FsError::Inval));
            }
            if d.flags & inode::iflags::INLINE_DATA == 0 {
                return Some(Ok(None));
            }
            let bytes = match inode::inline_data(rec, &d) {
                Ok(b) => b,
                Err(_) => return None,
            };
            let n = bytes.len().min(out.len());
            out.get_mut(..n)?.copy_from_slice(bytes.get(..n)?);
            Some(Ok(Some(n)))
        })
    }

    /// Lock-shared `&self` fast path for read-only block mapping (§11.2).
    #[allow(clippy::type_complexity)]
    pub fn try_map_read_ro(
        &self,
        ino: u64,
        logical: u64,
    ) -> Option<Result<Option<(Loc, Alts, u32)>, FsError>> {
        self.try_map_read_ro_gen(ino, 0, logical)
    }

    /// [`Fs::try_map_read_ro`] checking `expected_gen` when non-zero (§10.4).
    #[inline(never)]
    #[allow(clippy::type_complexity)]
    pub fn try_map_read_ro_gen(
        &self,
        ino: u64,
        expected_gen: u32,
        logical: u64,
    ) -> Option<Result<Option<(Loc, Alts, u32)>, FsError>> {
        let geo = self.ro_ready()?;
        // Extract inode & tail pointer under single bucket lock, then walk indirects
        // one bucket lock at a time (never nesting cache buckets on RO fast paths).
        let (d, tslot, ptr, path, n) = match self.with_ro_rec(geo, ino, |rec| {
            let d = match inode::read_record(rec, ino) {
                Ok(Some(d)) if !d.is_free() => d,
                Ok(_) => return Some(Err(FsError::Stale)),
                Err(_) => return None,
            };
            if !crate::reuse::is_current(expected_gen, d.generation) {
                return Some(Err(FsError::Stale));
            }
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Some(Err(FsError::Inval));
            }
            if d.flags & inode::iflags::INLINE_DATA != 0 {
                return Some(Ok(None));
            }
            let per = inode::ptrs_per_ind(geo.block_size());
            let tail_n = inode::tail_ptr_count(geo.inode_size, d.xattr_len);
            let (path, n) = match inode::ptr_path(logical, d.levels, tail_n, per) {
                Some(p) => p,
                None => return Some(Ok(None)),
            };
            let tslot = *path.first()?;
            let tail = inode::tail(rec).ok()?;
            let toff = tslot * <tess_format::addr::BlockPtr as tess_format::Fixed>::SIZE;
            let ptr = <tess_format::addr::BlockPtr as tess_format::Fixed>::from_bytes(
                tail.get(toff..toff + <tess_format::addr::BlockPtr as tess_format::Fixed>::SIZE)?,
            )
            .ok()?;
            Some(Ok(Some((d, tslot, ptr, path, n))))
        })? {
            Ok(Some(v)) => v,
            Ok(None) => return Some(Ok(None)),
            Err(e) => return Some(Err(e)),
        };
        match self.ro_bmap_from_ptr(geo, ino, &d, tslot, ptr, &path, n)? {
            Ok(Some((ptr, false))) => {
                let (l, a) = super::ptr_locs(geo, &ptr).ok()?;
                let bytes = u32::from(ptr.nsub) * (geo.sub_size() as u32);
                Some(Ok(Some((l, a, bytes))))
            }
            Ok(Some((_, true))) | Ok(None) => Some(Ok(None)),
            Err(e) => Some(Err(e)),
        }
    }

    /// Lock-shared `&self` fast path for [`Fs::lookup`] (§11.2).
    #[inline(never)]
    pub fn try_lookup_ro(&self, dir: u64, name: &[u8]) -> Option<Result<Option<Attr>, FsError>> {
        if check_name(name).is_err() {
            return Some(Err(check_name(name).err().unwrap_or(FsError::Inval)));
        }
        let geo = self.ro_ready()?;
        let h = tess_format::dir::name_hash(&geo.hash_salt, name);
        // Copy out only the small 1 KiB directory record under 1 bucket lock so
        // directory block lookups never nest cache bucket locks.
        type RoDirRec = Result<(DiskInode, Option<Option<u64>>, Vec<u8>), FsError>;
        let rec_copy: Option<RoDirRec> = self.with_ro_rec(geo, dir, |rec| {
            let d = match inode::read_record(rec, dir) {
                Ok(Some(d)) if !d.is_free() => d,
                Ok(_) => return Some(Err(FsError::Stale)),
                Err(_) => return None,
            };
            if !d.is_dir() {
                return Some(Err(FsError::NotDir));
            }
            if !self.ro_covers(TokenKey::InodeObj { ino: dir }) {
                return None;
            }
            if d.flags & inode::iflags::INLINE_DATA != 0 {
                let raw = inode::inline_data(rec, &d).ok()?;
                let v = tess_format::dir::InlineDirRef::new(raw).ok()?;
                let found = v.find(h, name).ok()?.map(|e| e.ino);
                return Some(Ok((d, Some(found), Vec::new())));
            }
            Some(Ok((d, None, rec.to_vec())))
        });
        let (d, inline_found, rec_buf) = match rec_copy? {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let found_ino = if let Some(ino) = inline_found {
            ino
        } else {
            let bs = geo.block_size();
            let pl_range = tess_format::block::payload_range(bs).ok()?;
            let mut found = None;
            let mut matched = false;
            for depth in (0..=d.dir_max_depth).rev() {
                let lb = tess_format::dir::bucket_block(h, depth);
                let ptr = match self.ro_bmap_rec(geo, dir, &d, &rec_buf, lb)? {
                    Ok(Some((p, _))) => p,
                    Ok(None) => continue,
                    Err(e) => return Some(Err(e)),
                };
                let (loc, _) = super::ptr_locs(geo, &ptr).ok()?;
                let exp = tess_format::block::Expect {
                    block_type: BlockType::Dir,
                    fs_id_lo: geo.fs_id_lo,
                    owner_ino: dir,
                    owner_gen: d.generation,
                    logical: lb,
                };
                let res = self.cache.with_verified_ro(loc, bs, |blk| {
                    let (hdr, _) = tess_format::block::open_trusted(blk, &exp).ok()?;
                    if hdr.level > depth || tess_format::dir::bucket_block(h, hdr.level) != lb {
                        return None;
                    }
                    let db = tess_format::dir::DirBlockRef::new(blk.get(pl_range.clone())?).ok()?;
                    let f = match db.find(h, name).ok()? {
                        Some(i) => Some(db.entry(i).ok()?.ino),
                        None => None,
                    };
                    Some(f)
                })??;
                found = res;
                matched = true;
                break;
            }
            if !matched {
                return None;
            }
            found
        };
        match found_ino {
            Some(ino) => match self.ro_inode(geo, ino)? {
                Ok(child) => Some(Ok(Some(attr(ino, &child, geo)))),
                Err(FsError::Stale) => Some(Err(FsError::Corrupt)),
                Err(e) => Some(Err(e)),
            },
            None => Some(Ok(None)),
        }
    }

    /// Write `[off .. off + data.len())` into an `INLINE_DATA` regular file if
    /// `new_size.max(off + data.len())` fits in its inline tail (`Ok(false)`:
    /// does not fit or already block-mapped, so map and write blocks instead).
    #[allow(clippy::too_many_arguments)]
    pub fn write_inline(
        &mut self,
        ino: u64,
        off: u64,
        data: &[u8],
        new_size: u64,
        mtime: Option<Ts>,
        ctime: Option<Ts>,
        now: Ts,
    ) -> Result<bool, FsError> {
        self.write_inline_gen(ino, 0, off, data, new_size, mtime, ctime, now)
    }

    /// [`Fs::write_inline`] checking `expected_gen` when non-zero (§10.4).
    #[allow(clippy::too_many_arguments)]
    pub fn write_inline_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        off: u64,
        data: &[u8],
        new_size: u64,
        mtime: Option<Ts>,
        ctime: Option<Ts>,
        now: Ts,
    ) -> Result<bool, FsError> {
        self.ready()?;
        self.run(|c| {
            Self::do_write_inline(c, ino, expected_gen, off, data, new_size, mtime, ctime, now)
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn do_write_inline(
        c: &mut Ctx<'_, L>,
        ino: u64,
        expected_gen: u32,
        off: u64,
        data: &[u8],
        new_size: u64,
        mtime: Option<Ts>,
        ctime: Option<Ts>,
        now: Ts,
    ) -> Result<bool, FsError> {
        if !c.has_subblocks {
            return Ok(false);
        }
        let mut d = c.inode_gen(ino, expected_gen)?;
        if d.mode & mode::S_IFMT != mode::S_IFREG {
            return Err(FsError::Inval);
        }
        if d.flags & inode::iflags::INLINE_DATA == 0 {
            return Ok(false);
        }
        let cap = inode::inline_capacity(c.geo.inode_size, d.xattr_len);
        let end = off.checked_add(data.len() as u64).ok_or(FsError::Inval)?;
        let final_size = new_size.max(end);
        if final_size > cap as u64 {
            return Ok(false);
        }
        let old_size = d.size as usize;
        d.size = final_size;
        if let Some(t) = mtime {
            d.mtime = t;
        }
        d.ctime = match ctime {
            Some(ct) => {
                if (ct.sec, ct.nsec) > (d.ctime.sec, d.ctime.nsec) {
                    ct
                } else {
                    d.ctime
                }
            }
            None => super::mono_ctime(d.ctime, now),
        };
        d.change_count += 1;
        c.put_inode(ino, &d)?;
        let rec = c.rec_mut(ino)?;
        let tail = inode::tail_mut(rec)?;
        let area = tail.get_mut(..cap).ok_or(FsError::Corrupt)?;
        let o = off as usize;
        let e = end as usize;
        let fsz = final_size as usize;
        if o > old_size {
            area.get_mut(old_size..o).ok_or(FsError::Corrupt)?.fill(0);
        }
        area.get_mut(o..e)
            .ok_or(FsError::Corrupt)?
            .copy_from_slice(data);
        if fsz < cap {
            area.get_mut(fsz..cap).ok_or(FsError::Corrupt)?.fill(0);
        }
        inode::reseal_record(rec)?;
        Ok(true)
    }

    /// Compact a small block-mapped regular file into `INLINE_DATA` (`restripe`
    /// / `migrate` online space reclamation, §7.5, §10.2).
    pub fn compact_inline(
        &mut self,
        ino: u64,
        data: &[u8],
        size: u64,
        now: Ts,
    ) -> Result<bool, FsError> {
        self.ready()?;
        self.freeing(|f| {
            f.run(|c| {
                if !c.has_subblocks {
                    return Ok(false);
                }
                let d = c.inode(ino)?;
                if d.mode & mode::S_IFMT != mode::S_IFREG
                    || d.flags & inode::iflags::INLINE_DATA != 0
                    || d.size != size
                    || (data.len() as u64) < size
                {
                    return Ok(false);
                }
                let cap = inode::inline_capacity(c.geo.inode_size, d.xattr_len);
                if size > cap as u64 {
                    return Ok(false);
                }
                if size == 0 {
                    if c.next_mapped(ino, 0)?.is_some() {
                        return Ok(false);
                    }
                } else {
                    if c.next_mapped(ino, 1)?.is_some() {
                        return Ok(false);
                    }
                    if c.bmap(ino, 0, Create::No)?.is_some_and(|m| m.unwritten) {
                        return Ok(false);
                    }
                }
                c.truncate_blocks(ino, 0)?;
                let mut d2 = c.inode(ino)?;
                let cap2 = inode::inline_capacity(c.geo.inode_size, d2.xattr_len);
                if size > cap2 as u64 {
                    return Ok(false);
                }
                d2.flags |= inode::iflags::INLINE_DATA;
                d2.levels = 0;
                d2.size = size;
                d2.ctime = super::mono_ctime(d2.ctime, now);
                d2.change_count += 1;
                c.put_inode(ino, &d2)?;
                let rec = c.rec_mut(ino)?;
                let tail = inode::tail_mut(rec)?;
                let area = tail.get_mut(..cap2).ok_or(FsError::Corrupt)?;
                area.fill(0);
                let sz = size as usize;
                area.get_mut(..sz)
                    .ok_or(FsError::Corrupt)?
                    .copy_from_slice(data.get(..sz).ok_or(FsError::Corrupt)?);
                inode::reseal_record(rec)?;
                Ok(true)
            })
        })
    }

    /// Consume and clear whether a non-freeing data allocation hit `NoSpace` (§17.3).
    pub fn take_data_nospace(&mut self) -> bool {
        let v = self.alloc.data_nospace();
        self.alloc.set_data_nospace(false);
        v
    }

    /// Estimated data occupancy percentage (`0..=100`) of `pool`, or `None` if
    /// `pool` has no ready online disk taking data (§17.2).
    pub fn pool_occupancy_pct(&self, pool: u16) -> Option<u8> {
        let geo = self.geo.as_ref()?;
        let down = self.alloc.down_snapshot();
        let hdr = super::mkfs::DESC_AREA.div_ceil(geo.block_size() as u64);
        let mut has_disk = false;
        let mut total: u64 = 0;
        let mut free: u64 = 0;
        for d in &geo.disks {
            if d.takes(Use::Data(pool)) && !down.contains(&d.index) {
                has_disk = true;
                total = total.saturating_add(d.n_blocks.saturating_sub(hdr));
                free = free.saturating_add(self.alloc.disk_free_estimate(d.index));
            }
        }
        if !has_disk {
            return None;
        }
        if pool == 0 {
            let meta_rsv = geo.pool0_meta_reserve();
            let meta_free: u64 = geo
                .disks
                .iter()
                .filter(|d| d.takes(Use::Meta) && !down.contains(&d.index))
                .map(|d| self.alloc.disk_free_estimate(d.index))
                .sum();
            if meta_free <= meta_rsv {
                return Some(100);
            }
            free = free.min(meta_free - meta_rsv);
        }
        if free == 0 || total == 0 {
            return Some(100);
        }
        let used = total.saturating_sub(free);
        Some(((used.saturating_mul(100)) / total).min(100) as u8)
    }

    /// Copies of new data blocks of `ino` (§12.1, `tess file set-copies`,
    /// GPFS `mmchattr -r`): 1 to the file system's maximum. Existing blocks
    /// keep theirs until a replication job ([`MoveSel::Replicate`]).
    pub fn set_copies(&mut self, ino: u64, n: u8) -> Result<(), FsError> {
        self.ready()?;
        self.run(|c| {
            if n == 0 || n > c.geo.max_repl_data {
                return Err(FsError::Inval);
            }
            let mut d = c.inode(ino)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            if d.repl_data != n {
                d.repl_data = n;
                c.put_inode(ino, &d)?;
            }
            Ok(())
        })
    }

    /// Copies of new data blocks of `ino`.
    pub fn copies_of(&mut self, ino: u64) -> Result<u8, FsError> {
        self.ready()?;
        self.run(|c| {
            let d = c.inode(ino)?;
            Ok(c.data_copies(&d))
        })
    }

    /// Copies of new files' data blocks (§12.1, `tess fs set-copies`): `n`
    /// (at most the file system's maximum), 0: the recorded default. Kept
    /// across remounts by the embedder (it comes with every mount).
    pub fn set_default_copies(&mut self, n: u8) {
        self.default_copies = n;
        self.apply_default_copies();
    }

    /// Copies of each new metadata block (§12, from the configuration;
    /// 0: the default recorded at mkfs), at most the maximum.
    pub fn set_meta_copies(&mut self, n: u8) {
        self.meta_copies = n;
        self.apply_default_copies();
        self.miss.repair_region = None;
    }

    fn apply_default_copies(&mut self) {
        let (m, mrec) = (self.meta_copies, self.desc_repl_meta);
        if let Some(g) = self.geo.as_mut() {
            g.repl_meta = if m == 0 { mrec } else { m.min(g.max_repl_meta) }.max(1);
        }
        let (n, rec) = (self.default_copies, self.desc_repl_data);
        if let Some(g) = self.geo.as_mut() {
            g.repl_data = if n == 0 { rec } else { n.min(g.max_repl_data) }.max(1);
        }
    }

    /// The copy at `at` of the block of the zero or copy write popped
    /// last (`pop_io`) missed it (its disk is down): marked stale before
    /// the next commit (§12.7). A data write the embedder makes itself
    /// (page writeback, direct I/O) reports with [`Fs::missed_data`].
    pub fn missed_copy(&mut self, at: Loc, len: u64) {
        match self.cur_owner {
            Some((ino, l)) => {
                self.note_mark(ino, l, at);
                self.miss_at(at, ino);
            }
            // Metadata (§12.4): no stale bit, no known owner; a write may
            // hold several units (merged).
            None => self.miss_unknown(at, len),
        }
    }

    /// Copy `at` of data block `logical` of `ino` missed a write the
    /// embedder made (§12.7): marked stale before the next commit.
    pub fn missed_data(&mut self, ino: u64, logical: u64, at: Loc) {
        self.note_mark(ino, logical, at);
        self.miss_at(at, ino);
    }

    /// Whether missed-copy data writes are waiting to be marked stale in
    /// their inode block maps.
    pub fn has_missed(&self) -> bool {
        !self.missed.is_empty()
    }

    /// The marks not void.
    pub(super) fn marks_due(&self) -> impl Iterator<Item = &super::missed::Mark> {
        let geo = self.geo.as_ref();
        self.missed
            .iter()
            .filter(move |m| geo.is_some_and(|g| !m.void(g)))
    }

    fn note_mark(&mut self, ino: u64, logical: u64, at: Loc) {
        let rgen = self.started_gen(super::split_disk(at.disk).0);
        self.missed.push(super::missed::Mark {
            ino,
            logical,
            at,
            rgen,
        });
    }

    fn mark_missed(&mut self) -> Result<(), FsError> {
        if self.missed.is_empty() || self.is_read_only() {
            return Ok(());
        }
        let v = core::mem::take(&mut self.missed);
        let r = self.run(|c| {
            for m in &v {
                // A repair of the disk began since: it rewrites the copy
                // (or has), which a mark would then hide from readers for
                // good. (Looked up inside the transaction: it holds the
                // barrier, so the disk table is up to date.)
                if m.void(c.geo) {
                    continue;
                }
                // (and on the missed-update list, below)
                // A file deleted meanwhile has nothing left to mark.
                match c.mark_stale_at(m.ino, m.logical, m.at) {
                    Ok(()) | Err(FsError::NoEnt | FsError::Stale | FsError::Inval) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        });
        if r.is_err() {
            self.missed = v;
        } else {
            for m in &v {
                if self.geo.as_ref().is_some_and(|g| !m.void(g)) {
                    self.miss_at(m.at, m.ino);
                }
            }
        }
        r
    }

    /// Disks that are down (§6.4): new blocks and their copies go
    /// elsewhere.
    pub fn set_down_disks(&mut self, down: alloc::collections::BTreeSet<u32>) {
        // Inserted one by one: collecting into `BTreeSet` pulls in `driftsort` (4 KiB stack frame).
        let mut rec = alloc::collections::BTreeSet::new();
        for &d in &down {
            if self.alloc.is_recovering(d) {
                rec.insert(d);
            }
        }
        self.alloc.set_down_disks(down, rec);
    }

    /// Of the down disks, those being repaired (§12.7): a repair job may
    /// put missing copies there.
    pub fn set_recovering_disks(&mut self, rec: alloc::collections::BTreeSet<u32>) {
        let down = self.alloc.down_snapshot();
        self.alloc.set_down_disks(down, rec);
    }

    /// Pool and copies of a new regular file `name`: the first matching
    /// `SET POOL` rule (its `REPLICATE`), else the default pool (§17.2).
    fn place(
        &self,
        name: &[u8],
        fileset: Option<&[u8]>,
        n: &NewInode,
        now: Ts,
    ) -> (u16, Option<u8>, u32) {
        let Some(geo) = self.geo.as_ref() else {
            return (0, None, 0);
        };
        let dflt = geo.default_pool();
        if n.mode & mode::S_IFMT != mode::S_IFREG || !self.policy.places() {
            return (dflt, None, 0);
        }
        let a = crate::policy::Attrs {
            name: Some(name),
            fileset: fileset.or(Some(b"root")),
            uid: Some(n.uid),
            gid: Some(n.gid),
            mode: Some(n.mode),
            size: Some(0),
            kb_allocated: Some(0),
            nlink: Some(1),
            atime: Some(now.sec),
            mtime: Some(now.sec),
            ctime: Some(now.sec),
            btime: Some(now.sec),
            now: now.sec,
            ..crate::policy::Attrs::default()
        };
        let bs = geo.data_block_size();
        let can_tier = self.has_tiering() && geo.fast_tier_pool().is_some();
        let chosen = self.policy.placement_with(&a, |pool_name, limit| {
            let Some(pid) = geo.pool_by_name(pool_name.as_bytes()) else {
                return false;
            };
            let Some(occ) = self.pool_occupancy_pct(pid) else {
                return false;
            };
            match limit {
                Some(lim) => occ < lim,
                None => true,
            }
        });
        match chosen {
            Some(pl) => {
                let pid = geo.pool_by_name(pl.pool.as_bytes()).unwrap_or(dflt);
                let fb = match pl.fast_tier_range {
                    Some(bytes) if can_tier && bytes > 0 => {
                        u32::try_from(bytes.div_ceil(bs)).unwrap_or(u32::MAX)
                    }
                    _ => 0,
                };
                (pid, pl.replicate, fb)
            }
            None => (dflt, None, 0),
        }
    }

    /// Create an unnamed regular file (`O_TMPFILE`) with link count 0: it
    /// is freed like an unlinked file when the last user closes it, unless
    /// [`Fs::link`] gives it a name first. `dir` is only recorded as its
    /// parent hint.
    pub fn create_tmp(&mut self, dir: u64, n: NewInode, now: Ts) -> Result<Attr, FsError> {
        self.ready()?;
        if n.mode & mode::S_IFMT != mode::S_IFREG {
            return Err(FsError::Inval);
        }
        self.run(|c| Self::do_create_tmp(c, dir, n, now))
    }

    fn do_create_tmp(c: &mut Ctx<'_, L>, dir: u64, n: NewInode, now: Ts) -> Result<Attr, FsError> {
        let fileset = c.dir_inode(dir)?.fileset;
        let (ino, generation) = alloc_and_init_inode(c, None)?;
        let inline = c.has_subblocks;
        let d = DiskInode {
            fileset,
            mode: n.mode,
            nlink: 0,
            uid: n.uid,
            gid: n.gid,
            atime: now,
            mtime: now,
            ctime: now,
            btime: now,
            generation,
            // New files get the file system's default (§12.1).
            repl_data: c.geo.repl_data,
            repl_meta: 1,
            parent_hint: dir,
            pool: c.geo.default_pool(),
            flags: if inline {
                inode::iflags::INLINE_DATA
            } else {
                0
            },
            ..DiskInode::default()
        };
        c.put_inode(ino, &d)?;
        if inline {
            let rec = c.rec_mut(ino)?;
            inode::tail_mut(rec)?.fill(0);
            inode::reseal_record(rec)?;
        }
        // Unnamed from the start: an orphan until linked.
        c.set_orphan(ino, true)?;
        let d = c.inode(ino)?;
        Ok(attr(ino, &d, c.geo))
    }

    /// Remove `name` from `dir` (`rmdir` for directories). Returns the
    /// victim's attributes after the link count dropped; when `nlink`
    /// reaches 0 the caller frees it with [`Fs::free_inode`] once it is no
    /// longer open.
    pub fn unlink(&mut self, dir: u64, name: &[u8], rmdir: bool, now: Ts) -> Result<Attr, FsError> {
        self.ready()?;
        check_name(name)?;
        self.freeing(|f| f.unlink_in(dir, name, rmdir, now))
    }

    /// Run `op`, which frees space, allowed to use the reserve (§10.6).
    pub(super) fn freeing<R>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<R, FsError>,
    ) -> Result<R, FsError> {
        self.alloc.set_freeing(true);
        let r = op(self);
        self.alloc.set_freeing(false);
        r
    }

    fn unlink_in(&mut self, dir: u64, name: &[u8], rmdir: bool, now: Ts) -> Result<Attr, FsError> {
        let dedup = self.miss.pending_dedup;
        let level15 = self.level15_allowed;
        let log_blocks = self.dedup_log_blocks();
        let a = self.run(|c| {
            let a = Self::do_unlink(c, dir, name, rmdir, now)?;
            c.record_dedup(level15, log_blocks, dedup, dir, a.ino, 0, 0)?;
            Ok(a)
        })?;
        self.miss.pending_dedup = None;
        Ok(a)
    }

    #[inline(never)]
    fn unlink_check(
        c: &mut Ctx<'_, L>,
        dir: u64,
        name: &[u8],
        rmdir: bool,
    ) -> Result<(u64, bool), FsError> {
        c.dir_inode(dir)?;
        let (ino, ft) = c.dir_lookup(dir, name)?.ok_or(FsError::NoEnt)?;
        c.rec_for_change(ino)?;
        let d = c.inode(ino)?;
        // A fileset root goes with `tess fileset delete` (§16.2).
        if d.flags & inode::iflags::FSET_ROOT != 0 {
            return Err(FsError::Busy);
        }
        let is_dir = d.is_dir();
        match (rmdir, is_dir) {
            (true, false) => return Err(FsError::NotDir),
            (false, true) => return Err(FsError::IsDir),
            (true, true) if !c.dir_is_empty(ino)? => return Err(FsError::NotEmpty),
            _ => {}
        }
        if ft != ftype_of(d.mode) && ft != ftype::UNKNOWN {
            return Err(FsError::Corrupt);
        }
        Ok((ino, is_dir))
    }

    #[inline(never)]
    fn unlink_finish(
        c: &mut Ctx<'_, L>,
        dir: u64,
        ino: u64,
        is_dir: bool,
        now: Ts,
    ) -> Result<Attr, FsError> {
        let out = {
            let mut d = c.inode(ino)?;
            d.nlink = if is_dir { 0 } else { d.nlink.saturating_sub(1) };
            d.ctime = super::mono_ctime(d.ctime, now);
            c.put_inode(ino, &d)?;
            if d.nlink == 0 {
                c.set_orphan(ino, true)?;
                d = c.inode(ino)?;
            }
            attr(ino, &d, c.geo)
        };
        let mut p = c.inode(dir)?;
        if is_dir {
            p.nlink = p.nlink.saturating_sub(1);
        }
        p.mtime = now;
        p.ctime = super::mono_ctime(p.ctime, now);
        p.change_count += 1;
        c.put_inode(dir, &p)?;
        Ok(out)
    }

    #[inline(never)]
    fn do_unlink(
        c: &mut Ctx<'_, L>,
        dir: u64,
        name: &[u8],
        rmdir: bool,
        now: Ts,
    ) -> Result<Attr, FsError> {
        let (ino, is_dir) = Self::unlink_check(c, dir, name, rmdir)?;
        c.dir_remove(dir, name)?;
        Self::unlink_finish(c, dir, ino, is_dir, now)
    }

    /// Storage pool of a regular file (where its new data blocks go).
    pub fn pool_of(&mut self, ino: u64) -> Result<u16, FsError> {
        self.ready()?;
        self.run(|c| Ok(c.inode(ino)?.pool))
    }

    /// Storage pool, data copies, `fast_tier_blocks`, `ILL_PLACED` flag, and
    /// decayed `FILE_HEAT` of `ino` (§17.2, §17.4).
    pub fn file_tier_info(
        &mut self,
        ino: u64,
        now_sec: i64,
    ) -> Result<(u16, u8, u32, bool, u32), FsError> {
        self.ready()?;
        let (pmins, loss) = (self.heat_period_mins, self.heat_loss_pct);
        self.run(|c| {
            let d = c.inode(ino)?;
            let copies = if d.mode & mode::S_IFMT == mode::S_IFREG {
                c.data_copies(&d)
            } else {
                1
            };
            let ill = d.flags & inode::iflags::ILL_PLACED != 0;
            let heat = crate::policy::effective_heat(d.heat, d.heat_period, now_sec, pmins, loss);
            Ok((d.pool, copies, d.fast_tier_blocks, ill, heat))
        })
    }

    /// Set `fast_tier_blocks` on regular file `ino` (`tess file set-fast-range`,
    /// §17.2). Caller then runs `tess_migrate` to move blocks to their tiers.
    pub fn set_fast_range(&mut self, ino: u64, fast_blocks: u32) -> Result<(), FsError> {
        self.ready()?;
        if fast_blocks > 0 {
            if self
                .geo
                .as_ref()
                .and_then(Geometry::fast_tier_pool)
                .is_none()
            {
                return Err(FsError::Inval);
            }
            self.enable_tiering()?;
        }
        self.run(|c| {
            let mut d = c.inode(ino)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            if d.fast_tier_blocks != fast_blocks {
                d.fast_tier_blocks = fast_blocks;
                c.put_inode(ino, &d)?;
            }
            Ok(())
        })
    }

    /// Verify that `ino` is an allocated regular file with `generation` (`ESTALE`
    /// otherwise; `MIGRATE_INO`, §17.3).
    pub fn check_generation(&mut self, ino: u64, generation: u32) -> Result<Attr, FsError> {
        self.ready()?;
        self.run(|c| {
            let d = c.inode(ino)?;
            if d.nlink == 0
                || d.flags & inode::iflags::ORPHAN != 0
                || d.generation != generation
                || d.mode & mode::S_IFMT != mode::S_IFREG
            {
                return Err(FsError::Stale);
            }
            Ok(attr(ino, &d, c.geo))
        })
    }

    /// Scan at most `max` (capped at 16 so `tess_tokset` stays small) allocated
    /// inodes from `from_ino`, returning live linked regular files (`ISCAN`, §17.3).
    #[inline(never)]
    pub fn iscan_step(
        &mut self,
        from_ino: u64,
        max: usize,
        now_sec: i64,
    ) -> Result<(Vec<tess_proto::ctl::IscanEntry>, u64, bool), FsError> {
        self.ready()?;
        let max = max.clamp(1, 16);
        let from = from_ino.max(super::geo::sysino::FIRST_USER);
        let per = u64::from(tess_format::inomap::INOS_PER_REGION);
        let first_r = u32::try_from(from / per).unwrap_or(u32::MAX);
        let n_reg = self.geo.as_ref().ok_or(FsError::Stale)?.n_ino_regions;
        if first_r >= n_reg {
            return Ok((Vec::new(), u64::from(n_reg) * per, true));
        }
        // Bound each `TESS_RUN` call to at most 16 regions (1 MiB in cache,
        // <= 16 `InoRegion` tokens pinned) so large `n_ino_regions` never
        // thrash the metadata cache or exceed `TESS_MAX_TOK_ROUNDS`.
        let end_r = first_r.saturating_add(16).min(n_reg);
        let sub_kb = (self.geo.as_ref().ok_or(FsError::Stale)?.sub_size() / 1024).max(1);
        let (pmins, loss) = (self.heat_period_mins, self.heat_loss_pct);
        self.run(|c| {
            let mut fsets: Option<Vec<tess_format::systab::FilesetEntry>> = None;
            let mut out = Vec::new();
            let mut visited = 0usize;
            for r in first_r..end_r {
                for ino in c.ino_used_from(r, from)? {
                    if ino < super::geo::sysino::FIRST_USER {
                        continue;
                    }
                    let d = c.inode(ino)?;
                    visited += 1;
                    if d.mode & mode::S_IFMT == mode::S_IFREG
                        && d.nlink > 0
                        && d.flags & inode::iflags::ORPHAN == 0
                    {
                        let fname = if d.fileset == 0 {
                            b"root".to_vec()
                        } else {
                            let fs_list = match &fsets {
                                Some(v) => v,
                                None => fsets.insert(c.filesets()?),
                            };
                            fs_list.iter().find(|e| e.id == d.fileset).map_or_else(
                                || b"root".to_vec(),
                                |e| e.name.iter().copied().take_while(|b| *b != 0).collect(),
                            )
                        };
                        let heat = u64::from(crate::policy::effective_heat(
                            d.heat,
                            d.heat_period,
                            now_sec,
                            pmins,
                            loss,
                        ));
                        out.push(tess_proto::ctl::IscanEntry {
                            ino,
                            generation: d.generation,
                            mode: d.mode,
                            nlink: d.nlink,
                            uid: d.uid,
                            gid: d.gid,
                            size: d.size,
                            kb_allocated: d.nsub.saturating_mul(sub_kb),
                            atime: d.atime.sec,
                            mtime: d.mtime.sec,
                            ctime: d.ctime.sec,
                            btime: d.btime.sec,
                            pool: d.pool,
                            fileset: tess_proto::wire::Bytes(fname),
                            fast_blocks: d.fast_tier_blocks,
                            ill_placed: d.flags & inode::iflags::ILL_PLACED != 0,
                            heat,
                        });
                    }
                    if visited >= max {
                        return Ok((out, ino + 1, false));
                    }
                }
            }
            Ok((out, u64::from(end_r) * per, end_r >= n_reg))
        })
    }

    /// Scan directory entries sequentially across `ROOT` and allocated user
    /// directories starting at `(from_ino, from_pos)` (`DSCAN`, §17.3).
    #[inline(never)]
    pub fn dscan_step(
        &mut self,
        from_ino: u64,
        from_pos: u64,
        max: usize,
    ) -> Result<(Vec<tess_proto::ctl::DscanEntry>, u64, u64, bool), FsError> {
        self.ready()?;
        let max = max.clamp(1, 64);
        let n_reg = self.geo.as_ref().ok_or(FsError::Stale)?.n_ino_regions;
        if from_ino <= super::geo::sysino::ROOT {
            let pos = if from_ino == super::geo::sysino::ROOT {
                from_pos
            } else {
                0
            };
            return self.run(|c| {
                let (ents, eof) = c.dir_read(super::geo::sysino::ROOT, pos, max)?;
                let last_next = ents.last().map_or(pos, |e| e.next);
                let out = ents
                    .into_iter()
                    .map(|e| tess_proto::ctl::DscanEntry {
                        dir_ino: super::geo::sysino::ROOT,
                        ino: e.ino,
                        ftype: e.ftype,
                        name: tess_proto::wire::Bytes(e.name),
                    })
                    .collect();
                if !eof {
                    Ok((out, super::geo::sysino::ROOT, last_next, false))
                } else {
                    Ok((out, super::geo::sysino::FIRST_USER, 0, n_reg == 0))
                }
            });
        }
        let from = from_ino.max(super::geo::sysino::FIRST_USER);
        let per = u64::from(tess_format::inomap::INOS_PER_REGION);
        let first_r = u32::try_from(from / per).unwrap_or(u32::MAX);
        if first_r >= n_reg {
            return Ok((Vec::new(), u64::from(n_reg) * per, 0, true));
        }
        let end_r = first_r.saturating_add(8).min(n_reg);
        self.run(|c| {
            let mut out = Vec::new();
            let mut visited_inos = 0usize;
            for r in first_r..end_r {
                for ino in c.ino_used_from(r, from)? {
                    if ino < super::geo::sysino::FIRST_USER {
                        continue;
                    }
                    let d = c.inode(ino)?;
                    visited_inos += 1;
                    if d.is_dir()
                        && d.nlink > 0
                        && d.flags & inode::iflags::ORPHAN == 0
                        && !c.geo.is_fileset_unlinked(d.fileset)
                    {
                        let pos = if ino == from_ino { from_pos } else { 0 };
                        let rem = max.saturating_sub(out.len());
                        if rem == 0 {
                            return Ok((out, ino, pos, false));
                        }
                        let (ents, eof) = c.dir_read(ino, pos, rem)?;
                        let last_next = ents.last().map_or(pos, |e| e.next);
                        out.extend(ents.into_iter().map(|e| tess_proto::ctl::DscanEntry {
                            dir_ino: ino,
                            ino: e.ino,
                            ftype: e.ftype,
                            name: tess_proto::wire::Bytes(e.name),
                        }));
                        if !eof {
                            return Ok((out, ino, last_next, false));
                        }
                        if out.len() >= max {
                            return Ok((out, ino + 1, 0, false));
                        }
                    }
                    if visited_inos >= 8 {
                        return Ok((out, ino + 1, 0, false));
                    }
                }
            }
            Ok((out, u64::from(end_r) * per, 0, end_r >= n_reg))
        })
    }

    /// Pool migration (§17.3, `tess file migrate`): [`Fs::move_alloc`]
    /// with [`MoveSel::Pool`].
    pub fn migrate_alloc(
        &mut self,
        ino: u64,
        first: u64,
        max: usize,
        pool: u16,
    ) -> Result<MoveBatch, FsError> {
        self.move_alloc(ino, first, max, MoveSel::Pool(pool))
    }

    /// Step 2 of a pool migration: [`Fs::move_switch`].
    pub fn migrate_switch(
        &mut self,
        ino: u64,
        pool: u16,
        moved: &[MoveItem],
    ) -> Result<(), FsError> {
        self.move_switch(ino, MoveSel::Pool(pool), moved)
    }

    /// Moving data blocks, step 1 (pool migration, disk emptying,
    /// restripe, replication; §17.3, §18.2, §12.1): for up to `max` data
    /// blocks of `ino` from logical block `first` that `sel` wants
    /// changed, allocate the new copies; returns what to copy (each
    /// [`MoveItem`]) and where to continue (`None`: done). The caller
    /// copies each `from` to `to`, makes the copies durable and passes
    /// them to [`Fs::move_switch`]. Unwritten (preallocated) blocks hold
    /// no data and extra copies hold nothing new: they change at once.
    /// The caller holds the file's range token in `XW` with its dirty data
    /// written back, so the blocks do not change meanwhile. A crash before
    /// the switch leaks the new blocks until `fsck --repair`.
    pub fn move_alloc(
        &mut self,
        ino: u64,
        first: u64,
        max: usize,
        sel: MoveSel,
    ) -> Result<MoveBatch, FsError> {
        self.ready()?;
        let res = self.run(|c| {
            if let MoveSel::OffDisk(victim) = sel
                && super::snap::snapped(ino)
                && !c.geo.snaps.is_empty()
            {
                return c.move_alloc_snap_off(ino, first, max, victim);
            }
            let d = match c.inode(ino) {
                Ok(d) => d,
                Err(FsError::Stale) if matches!(sel, MoveSel::OffDisk(_)) => {
                    return Ok((Vec::new(), None));
                }
                Err(e) => return Err(e),
            };
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                if matches!(sel, MoveSel::OffDisk(_)) {
                    return Ok((Vec::new(), None));
                }
                return Err(FsError::Inval);
            }
            if let MoveSel::Pool(p) = sel
                && !c.geo.disks.iter().any(|x| x.takes(Use::Data(p)))
            {
                return Err(FsError::Inval);
            }
            if let MoveSel::Replicate(n) = sel
                && n > 0
                && d.repl_data != n
            {
                if n > c.geo.max_repl_data {
                    return Err(FsError::Inval);
                }
                let mut d2 = d;
                d2.repl_data = n;
                c.put_inode(ino, &d2)?;
            }
            let d = c.inode(ino)?;
            let want = c.data_copies(&d);
            let mut out = Vec::new();
            // Scan in bounded windows of 2,048 logical blocks (~1 indirect
            // block = 128 MiB) so multi-gigabyte already-striped files never
            // hold the mount lock across hundreds of thousands of blocks.
            let win_to = first.saturating_add(2048);
            let (ptrs, win_next) = c.replica_ptrs(ino, false, first, win_to)?;
            let bs = c.geo.data_block_size();
            let n_ptrs = ptrs.len();
            for (idx, (l, p)) in ptrs.into_iter().enumerate() {
                // At most one item per copy the block has or gets.
                let have = p.replicas().count();
                let bound = match sel {
                    MoveSel::Replicate(_) | MoveSel::Repair(_) | MoveSel::RepairAll(_) => {
                        have.max(usize::from(want))
                    }
                    _ => have,
                };
                if out.len() + bound > max {
                    if out.is_empty() {
                        return Err(FsError::Inval);
                    }
                    return Ok((out, Some(l)));
                }
                let is_last_mapped = idx + 1 == n_ptrs
                    && d.size > l.saturating_mul(bs)
                    && d.size < (l + 1).saturating_mul(bs)
                    && (win_next.is_none() || c.next_mapped(ino, l + 1)?.is_none());
                c.move_copies(
                    ino,
                    d.size,
                    is_last_mapped,
                    l,
                    &p,
                    sel,
                    want,
                    d.fast_tier_blocks,
                    &mut out,
                )?;
            }
            if first == 0
                && win_next.is_none()
                && let MoveSel::Pool(pool) = sel
                && out.is_empty()
            {
                let mut d2 = c.inode(ino)?;
                if d2.pool != pool {
                    d2.pool = pool;
                    c.put_inode(ino, &d2)?;
                }
            }
            Ok((out, win_next))
        })?;
        let (out, win_next) = res;
        if let (Some(geo), Some(j)) = (self.geo.as_ref(), self.jnl.as_mut()) {
            let sub = geo.sub_size() as u32;
            for m in &out {
                if m.how == move_how::REPLACE || m.how == move_how::ADD {
                    let to_a = geo.addr_of(m.to.disk, m.to.off)?;
                    let nsub = if m.len == 0 {
                        geo.data_block_sys_subs()
                    } else {
                        (m.len / sub).max(1) as u16
                    };
                    j.add_move_intent(ino, m.logical, to_a, nsub);
                }
            }
        }
        Ok((out, win_next))
    }

    /// Moving data blocks, step 2: point each block at its new copies and
    /// free the old ones; a pool migration also makes the pool the file's
    /// pool (new blocks go there).
    pub fn move_switch(
        &mut self,
        ino: u64,
        sel: MoveSel,
        moved: &[MoveItem],
    ) -> Result<(), FsError> {
        self.ready()?;
        self.run(|c| {
            if let MoveSel::OffDisk(victim) = sel
                && super::snap::snapped(ino)
                && !c.geo.snaps.is_empty()
            {
                return c.move_switch_snap_off(ino, victim, moved);
            }
            let sub = c.geo.sub_size() as u32;
            let mut orig_meta: Option<(u64, u16, u64)> = None;
            for m in moved {
                if m.how == move_how::LOST {
                    c.free_range(ino, m.logical, m.logical + 1)?;
                    continue;
                }
                let to_a = c.geo.addr_of(m.to.disk, m.to.off)?;
                let slot = usize::from(m.slot);
                let bit = 1u16 << slot;
                if m.how == move_how::REWRITE {
                    // Fresh again (if it is still that copy).
                    c.remap(ino, m.logical, |p| {
                        let mut n = *p;
                        if n.addr.get(slot) == Some(&to_a) {
                            n.flags &= !bit;
                        }
                        Ok(n)
                    })?;
                    continue;
                }
                let want_nsub = if m.len == 0 {
                    c.geo.subs_per_block() as u16
                } else {
                    (m.len / sub) as u16
                };
                let from_a = c.geo.addr_of(m.from.disk, m.from.off)?;
                let mut freed = None;
                let mut nsub_shrink = 0u16;
                let down = c.alloc.down_snapshot();
                let epoch = c.geo.snap_epoch;
                let old = c.remap(ino, m.logical, |p| {
                    let mut n = *p;
                    let (old_nsub, old_birth) = match orig_meta {
                        Some((lg, on, ob)) if lg == m.logical => (on, ob),
                        _ => {
                            orig_meta = Some((m.logical, p.nsub, p.birth_epoch()));
                            if want_nsub < p.nsub {
                                nsub_shrink = p.nsub - want_nsub;
                                n.nsub = want_nsub;
                                n.birth = epoch;
                                n.flags &= !tess_format::addr::ptr_flags::HAS_CSUM;
                            }
                            (p.nsub, p.birth_epoch())
                        }
                    };
                    // Moved with another copy's data.
                    let stale = p.is_stale(slot)
                        || p.addr.get(slot).is_some_and(|a| down.contains(&a.disk));
                    let s = n.addr.get_mut(slot).ok_or(FsError::Inval)?;
                    match m.how {
                        // A stale copy moves with a fresh copy's data.
                        move_how::REPLACE if *s == from_a || stale => {
                            freed = Some((*s, old_nsub, old_birth));
                            *s = to_a;
                        }
                        move_how::ADD if s.is_null() => *s = to_a,
                        _ => return Err(FsError::Inval),
                    }
                    n.flags &= !bit;
                    Ok(n)
                })?;
                if old.is_none() {
                    return Err(FsError::Inval);
                }
                if nsub_shrink > 0 {
                    c.add_nsub_count(ino, nsub_shrink, false)?;
                }
                if let Some((a, old_nsub, old_birth)) = freed {
                    c.release_sub(ino, a, old_nsub, old_birth)?;
                }
            }
            if let MoveSel::Pool(pool) = sel {
                let mut d = c.inode(ino)?;
                let mut dirty = false;
                if d.pool != pool {
                    d.pool = pool;
                    dirty = true;
                }
                if d.flags & inode::iflags::ILL_PLACED != 0 {
                    let still_spilled = if d.fast_tier_blocks > 0
                        && let Some(ft) = c.geo.fast_tier_pool()
                    {
                        c.has_block_outside_pool(ino, u64::from(d.fast_tier_blocks), ft)?
                    } else {
                        false
                    };
                    if !still_spilled {
                        d.flags &= !inode::iflags::ILL_PLACED;
                        dirty = true;
                    }
                }
                if dirty {
                    c.put_inode(ino, &d)?;
                }
            }
            Ok(())
        })?;
        if let (Some(geo), Some(j)) = (self.geo.as_ref(), self.jnl.as_mut()) {
            for m in moved {
                if (m.how == move_how::REPLACE || m.how == move_how::ADD)
                    && let Ok(to_a) = geo.addr_of(m.to.disk, m.to.off)
                {
                    j.clear_move_intent(ino, m.logical, to_a);
                }
            }
        }
        Ok(())
    }

    /// Abort an in-progress relocation batch (`move_alloc` succeeded, copy
    /// failed before `move_switch`): free any unreferenced newly allocated
    /// copies and clear their move intents (§7.9).
    pub fn move_abort(&mut self, ino: u64, moved: &[MoveItem]) -> Result<(), FsError> {
        self.ready()?;
        let items: Vec<(u64, tess_format::addr::DiskAddr, u16)> = {
            let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
            let sub = geo.sub_size() as u32;
            let mut v = Vec::new();
            for m in moved {
                if m.how == move_how::REPLACE || m.how == move_how::ADD {
                    let to_a = geo.addr_of(m.to.disk, m.to.off)?;
                    let nsub = if m.len == 0 {
                        geo.data_block_sys_subs()
                    } else {
                        (m.len / sub).max(1) as u16
                    };
                    v.push((m.logical, to_a, nsub));
                }
            }
            v
        };
        if !items.is_empty() {
            self.run(|c| {
                for &(logical, to_a, nsub) in &items {
                    if !c.chain_bmap_contains(ino, logical, to_a)? {
                        c.free_subblocks_idempotent(to_a, nsub)?;
                    }
                }
                Ok(())
            })?;
            if let Some(j) = self.jnl.as_mut() {
                for &(logical, to_a, _) in &items {
                    j.clear_move_intent(ino, logical, to_a);
                }
            }
        }
        Ok(())
    }

    /// Number of `(pool, region)` units covered by a `TRIM` job (§18.2).
    /// `arg == 0`: every pool; `arg == pool_id + 1`: only `pool_id`.
    pub fn trim_units(&self, arg: u32) -> u64 {
        let Some(geo) = self.geo.as_ref() else {
            return 0;
        };
        if arg == 0 {
            geo.pools.len() as u64 * u64::from(geo.n_regions)
        } else {
            let pid = (arg - 1) as u16;
            if geo.pools.iter().any(|p| p.id == pid) {
                u64::from(geo.n_regions)
            } else {
                0
            }
        }
    }

    /// Map a 0-based `TRIM` job unit index into `(pool_id, region)` (§18.2).
    pub fn trim_unit_target(&self, arg: u32, unit: u64) -> Option<(u16, u32)> {
        let geo = self.geo.as_ref()?;
        let nr = u64::from(geo.n_regions);
        if nr == 0 {
            return None;
        }
        if arg == 0 {
            let pidx = (unit / nr) as usize;
            let region = (unit % nr) as u32;
            geo.pools.get(pidx).map(|p| (p.id, region))
        } else {
            let pid = (arg - 1) as u16;
            if unit < nr && geo.pools.iter().any(|p| p.id == pid) {
                Some((pid, unit as u32))
            } else {
                None
            }
        }
    }

    /// Gather up to `max_spans` contiguous free-block spans (at most
    /// `max_blocks` 64 KiB blocks total) in `(pool, region)` starting at
    /// `(disk_pos, from_block)` and register them in `AllocState::trim_busy`
    /// (§18.2).
    pub fn trim_next(
        &mut self,
        pool: u16,
        region: u32,
        disk_pos: u32,
        from_block: u64,
        max_spans: usize,
        max_blocks: u64,
    ) -> Result<(Vec<super::TrimSpan>, u32, u64, bool), FsError> {
        self.ready()?;
        self.run(|c| c.trim_next(pool, region, disk_pos, from_block, max_spans, max_blocks))
    }

    /// Release spans previously reserved by [`Self::trim_next`] after their
    /// discard I/O (and any `NsdSettle`) has completed (§18.2).
    pub fn trim_release(&self, spans: &[super::TrimSpan]) {
        if spans.is_empty() {
            return;
        }
        let raw: Vec<(u32, u64, u64)> = spans
            .iter()
            .map(|s| (s.disk, s.start_block, s.start_block + s.n_blocks))
            .collect();
        self.alloc.trim_busy_remove(&raw);
    }

    /// Repair the metadata copies on disk `disk` of the inodes in
    /// `from..to` (system inodes included), at most `max` of them (§12.7;
    /// [`Ctx::repair_meta_of`]): under the barrier in `XW`, so every node
    /// has committed and nobody writes metadata until the copies are made
    /// (the embedder drains this call's I/O first). Returns the copies
    /// made and where to continue (`None`: done).
    pub fn repair_meta(
        &mut self,
        disk: u32,
        from: u64,
        to: u64,
        max: usize,
    ) -> Result<(u64, Option<u64>), FsError> {
        self.meta_pass(super::bmap::MetaFix::Repair(disk), from, to, max)
    }

    /// Move every metadata copy off disk `disk` (emptied or lost, §18.2)
    /// for the inodes in `from..to`, at most `max` of them, as
    /// [`Fs::repair_meta`]. Nothing for a disk without metadata.
    pub fn move_meta_off(
        &mut self,
        disk: u32,
        from: u64,
        to: u64,
        max: usize,
    ) -> Result<(u64, Option<u64>), FsError> {
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        if geo.disk(disk)?.usage == tess_format::desc::DiskUsage::DataOnly {
            return Ok((0, None));
        }
        self.meta_pass(super::bmap::MetaFix::MoveOff(disk), from, to, max)
    }

    /// [`Fs::meta_pass`] of a repair on a shared mount: the inodes in
    /// `from..to` (those in `scope` if given), at most `max`, one
    /// transaction each under the inode's own tokens.
    #[allow(clippy::too_many_lines)]
    fn repair_pass(
        &mut self,
        fix: super::bmap::MetaFix,
        from: u64,
        to: u64,
        max: usize,
        scope: Option<&alloc::collections::BTreeSet<u64>>,
    ) -> Result<((u64, Option<u64>), bool), FsError> {
        let per = u64::from(tess_format::inomap::INOS_PER_REGION);
        let n_regions = self.geo.as_ref().ok_or(FsError::Stale)?.n_ino_regions;
        // Resumed where an earlier retryable interruption of this exact step
        // stopped: each inode commits on its own, and a token taken away from
        // a later one (Need/NeedTok) ends the call; starting again at `from`
        // redid every inode before it, forever while another node kept writing.
        // Cleared on every normal return so a subsequent pass or job on the
        // same chunk boundary never skips an inode.
        let (mut cur, done_start, mut copies, mut mutated) = match self.miss.repair_resume {
            Some(r) if r.fix == fix && r.from == from && r.to == to && r.cur > from => {
                (r.cur, r.done, r.copies, r.mutated)
            }
            _ => {
                self.miss.repair_resume = None;
                (from.max(1), 0, 0, false)
            }
        };
        let has_snaps = !self.geo.as_ref().ok_or(FsError::Stale)?.snaps.is_empty();
        let include_snaps = has_snaps && matches!(fix, super::bmap::MetaFix::MoveOff(_));
        for done in done_start..=max {
            // The next inode to repair (including snapshot-only inodes when
            // emptying a disk while snapshots exist, §18.3).
            let live_next = match scope {
                Some(s) => s.range(cur..to).next().copied(),
                None => self.repair_next_allocated(fix, cur, to, per, n_regions)?,
            };
            let next = if include_snaps {
                let cap = live_next.unwrap_or(to);
                let snap_next = if cur < cap {
                    self.run(|c| c.snap_next_inode(cur, cap))?
                } else {
                    None
                };
                match (live_next, snap_next) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                }
            } else {
                live_next
            };
            let Some(ino) = next else {
                self.miss.repair_resume = None;
                self.miss.repair_cursor = None;
                self.miss.repair_region = None;
                return Ok(((copies, None), mutated));
            };
            if done == max {
                self.miss.repair_resume = None;
                return Ok(((copies, Some(ino)), mutated));
            }
            // A window of at most REPAIR_WINDOW of its metadata blocks:
            // one step never holds the mount long (an inode file or an
            // allocation map of thousands of blocks repaired whole held
            // it past the revoke deadline, wi15). Where it stopped is
            // kept for the next step, which starts at this inode again.
            let start = match self.miss.repair_cursor {
                Some(c) if c.fix == fix && c.to == to && c.ino == ino => c.next_block,
                _ => {
                    self.miss.repair_cursor = None;
                    0
                }
            };
            // Its blocks' copies are read from disk: this node commits
            // first if it has a unit of the inode dirty or pinned
            // ([`Fs::repair_needs_sync`]; another node committed its units
            // when it gave up the token). A
            // commit of everything before every inode made each step of
            // a repair under load wait for one, a third of a repair that
            // took an hour (chaos).
            let is_ifile_nonroot = ino == sysino::INODE_FILE && start > 0;
            let obj_mode = match fix {
                super::bmap::MetaFix::Repair(d) if d != 0 => Mode::Ro,
                _ => Mode::Xw,
            };
            let needs_sync = if ino == sysino::INODE_FILE {
                self.repair_ifile_needs_sync(start)?
            } else if ino < sysino::FIRST_USER {
                self.repair_sys_needs_sync(ino)
            } else {
                self.repair_needs_sync(ino)
            };
            if needs_sync {
                self.miss.repair_syncs += 1;
                self.sync()?;
            }
            let needs_barrier = ino < sysino::FIRST_USER && !is_ifile_nonroot;
            // Each non-root INODE_FILE leaf block acquires `subs_per_block()`
            // (32) InodeRec tokens; keep one leaf block per window so a single
            // step stays well within the kernel's per-op token-set cap (64)
            // and never mixes block 0's barrier XW with `first > 0` blocks.
            let win_budget = if ino == sysino::INODE_FILE {
                1
            } else {
                REPAIR_WINDOW
            };
            let (n, next) = self.run(|c| {
                if ino >= sysino::FIRST_USER {
                    c.need(TokenKey::InodeObj { ino }, obj_mode)?;
                } else if is_ifile_nonroot {
                    c.need(
                        TokenKey::InodeObj {
                            ino: sysino::INODE_FILE,
                        },
                        obj_mode,
                    )?;
                } else {
                    c.need(barrier_key(), Mode::Xw)?;
                }
                c.repair_win = Some((start, win_budget));
                c.repair_next = None;
                let n = c.repair_meta_of(ino, fix)?;
                let used = win_budget - c.repair_win.map_or(0, |w| w.1);
                let step_mutated = c.tx.has_writes();
                Ok(((n, used, step_mutated), c.repair_next))
            })?;
            if needs_barrier {
                self.note_barrier_xw();
            }
            let (n, used, step_mutated) = n;
            mutated |= step_mutated;
            copies += n;
            self.miss.repair_windows += 1;
            self.miss.repair_widest = self.miss.repair_widest.max(used);
            match next {
                Some(b) => {
                    self.miss.repair_cursor = Some(super::missed::RepairCursor {
                        fix,
                        to,
                        ino,
                        next_block: b,
                    });
                    self.miss.repair_resume = None;
                    return Ok(((copies, Some(ino)), mutated));
                }
                None => {
                    self.miss.repair_cursor = None;
                    cur = ino + 1;
                    self.miss.repair_resume = Some(super::missed::RepairResume {
                        fix,
                        from,
                        to,
                        cur,
                        done: done + 1,
                        copies,
                        mutated,
                    });
                }
            }
        }
        self.miss.repair_resume = None;
        self.miss.repair_cursor = None;
        self.miss.repair_region = None;
        Ok(((copies, None), mutated))
    }

    /// A repair step of user inode `ino` has to commit this node's
    /// metadata first ([`Fs::repair_pass`]): a unit of the inode dirty or
    /// pinned (including in an in-flight commit), or a dirty/pinned unit no
    /// token covers (which could be one). Unrelated in-flight commits and
    /// quota changes waiting to be folded are not.
    pub(super) fn repair_needs_sync(&self, ino: u64) -> bool {
        let rec_busy = self.geo.as_ref().is_some_and(|g| {
            self.cache.key_busy(&TokenKey::InodeRec {
                unit: g.rec_unit(ino),
            })
        });
        self.cache.any_busy_untagged()
            || self.cache.key_busy(&TokenKey::InodeObj { ino })
            || rec_busy
    }

    /// Whether a system inode (`ino < FIRST_USER`, `ino != INODE_FILE`) has
    /// dirty or pinned metadata units on this node that must be committed
    /// before copying its blocks from disk.
    pub(super) fn repair_sys_needs_sync(&self, ino: u64) -> bool {
        if matches!(
            ino,
            sysino::QUOTA_USER | sysino::QUOTA_GROUP | sysino::QUOTA_FILESET | sysino::FSETTAB
        ) && !self.cache.qpending.is_empty()
        {
            return true;
        }
        let rec_unit = self.geo.as_ref().map(|g| g.rec_unit(ino));
        self.cache.any_busy_matching(|k| match k {
            TokenKey::InodeObj { ino: i } => *i == ino,
            TokenKey::InodeRec { unit } => rec_unit.is_none_or(|u| *unit == u),
            TokenKey::FsGlobal { what } => {
                (ino == sysino::JNLTAB && *what == crate::tok::TOK_JNLTAB)
                    || (ino == sysino::FSETTAB && *what == crate::tok::TOK_FSETTAB)
                    || *what == crate::tok::TOK_META
            }
            TokenKey::InoRegion { .. } => ino == sysino::INO_ALLOC,
            TokenKey::AllocRegion { pool, .. } => ino == sysino::ALLOC_MAP + u64::from(*pool),
            TokenKey::Quota { kind, .. } => {
                (ino == sysino::QUOTA_USER && *kind == super::quota::kind::USER)
                    || (ino == sysino::QUOTA_GROUP && *kind == super::quota::kind::GROUP)
                    || (ino == sysino::QUOTA_FILESET && *kind == super::quota::kind::FILESET)
                    || (ino == sysino::FSETTAB && *kind == super::quota::kind::SPACE)
            }
            _ => false,
        })
    }

    /// Whether an `INODE_FILE` repair window starting at `start` needs to
    /// commit local metadata before copying from disk: only when an untagged
    /// unit is dirty/pinned, `INODE_FILE`'s object tree is dirty/pinned, or
    /// any `InodeRec` unit inside the next mapped leaf block is dirty/pinned.
    pub(super) fn repair_ifile_needs_sync(&mut self, start: u64) -> Result<bool, FsError> {
        if self.cache.any_busy_untagged()
            || self.cache.key_busy(&TokenKey::InodeObj {
                ino: sysino::INODE_FILE,
            })
        {
            return Ok(true);
        }
        if self.cache.dirty_bytes() == 0 && !self.cache.has_pinned() {
            return Ok(false);
        }
        let lb = if start == 0 {
            0
        } else {
            let next_lb = self.run(|c| {
                if c.locks.is_enabled() {
                    c.need(
                        TokenKey::InodeObj {
                            ino: sysino::INODE_FILE,
                        },
                        Mode::Ro,
                    )?;
                }
                c.next_mapped(sysino::INODE_FILE, start)
            })?;
            let Some((lb, _, _)) = next_lb else {
                return Ok(false);
            };
            lb
        };
        let Some(g) = self.geo.as_ref() else {
            return Ok(true);
        };
        let ipb = g.inodes_per_block();
        let ipu = (g.sub_size() / (g.inode_size.max(1) as u64)).max(1);
        let units_per_blk = (ipb / ipu).max(1);
        let first_u = lb.saturating_mul(units_per_blk);
        for u in first_u..first_u.saturating_add(units_per_blk) {
            if self.cache.key_busy(&TokenKey::InodeRec { unit: u }) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The next allocated inode from `cur`, below `to`, for a repair that
    /// visits every inode (§18.2): each inode region's allocated inodes
    /// are read once and kept. (Read per inode, each read needed the
    /// region's token, which the node creating files there holds in `XW`:
    /// a revoke and its commit per inode.) Inodes allocated since are
    /// written to every copy, the disk being repaired too, and need no
    /// repair; one freed since is stale when visited and skipped.
    fn repair_next_allocated(
        &mut self,
        fix: super::bmap::MetaFix,
        cur: u64,
        to: u64,
        per: u64,
        n_regions: u32,
    ) -> Result<Option<u64>, FsError> {
        let mut r = u32::try_from(cur / per).unwrap_or(u32::MAX);
        while r < n_regions {
            if !matches!(
                &self.miss.repair_region,
                Some(rr) if rr.fix == fix && rr.to == to && rr.region == r
            ) {
                let inos = self.run(|c| {
                    Ok(c.ino_states(r)?
                        .into_iter()
                        .map(|(i, _)| i)
                        .collect::<Vec<u64>>())
                })?;
                self.miss.repair_region = Some(super::missed::RepairRegion {
                    fix,
                    to,
                    region: r,
                    inos,
                });
            }
            if let Some(rr) = &self.miss.repair_region
                && let Some(&ino) = rr.inos.iter().find(|&&i| i >= cur)
            {
                return Ok((ino < to).then_some(ino));
            }
            r += 1;
        }
        Ok(None)
    }

    fn meta_pass_finish(
        &mut self,
        fix: super::bmap::MetaFix,
        from: u64,
        per_inode: bool,
        r: (u64, Option<u64>),
        mutated: bool,
    ) -> Result<(u64, Option<u64>), FsError> {
        let res = (|| -> Result<(), FsError> {
            // This node's journal may have moved: its next commit goes
            // there (after the copies queued above).
            if r.0 > 0 && matches!(fix, super::bmap::MetaFix::MoveOff(_)) {
                self.refresh_journal_blocks()?;
            }
            // A repair step of user inodes leaves what it changed (pointers
            // to added copies) to the next commit, which goes after the
            // flushes queued above. In-place rewrites (`Repair(d)` with
            // `d != 0` and no pointer changes) dirty no metadata and skip
            // the trailing full commit.
            let skip_in_place_sync =
                matches!(fix, super::bmap::MetaFix::Repair(d) if d != 0) && !mutated;
            if !(per_inode && self.locks.is_enabled())
                || (from < sysino::FIRST_USER && !skip_in_place_sync)
                || (r.0 > 0 && matches!(fix, super::bmap::MetaFix::MoveOff(_)))
            {
                self.sync()?;
            }
            if r.0 > 0 && matches!(fix, super::bmap::MetaFix::MoveOff(_)) {
                self.checkpoint()?;
            }
            // The descriptor names the blocks it names where they are now.
            self.desc_names_changed()?;
            Ok(())
        })();
        match res {
            Ok(()) => {
                self.miss.repair_pending_ret = None;
                Ok(r)
            }
            Err(
                e @ (FsError::Need
                | FsError::NeedCommit
                | FsError::NeedTok
                | FsError::NeedDrain
                | FsError::NeedAlloc),
            ) => Err(e),
            Err(e) => {
                self.miss.repair_pending_ret = None;
                Err(e)
            }
        }
    }

    fn meta_pass(
        &mut self,
        fix: super::bmap::MetaFix,
        from: u64,
        to: u64,
        max: usize,
    ) -> Result<(u64, Option<u64>), FsError> {
        self.ready()?;
        // Every metadata maintenance mode (single-disk repair, copy-count change,
        // and moving metadata off a disk) runs per-inode on shared mounts (§9.6,
        // §18.2): user inodes hold only their own InodeObj + InodeRec tokens,
        // non-root INODE_FILE blocks hold InodeObj{1} + their block's InodeRec
        // units, and only fixed system files + INODE_FILE block 0 take barrier XW.
        let per_inode = true;
        if let Some(p) = self.miss.repair_pending_ret {
            if p.fix == fix && p.from == from && p.to == to {
                return self.meta_pass_finish(fix, from, per_inode, p.ret, p.mutated);
            }
            self.miss.repair_pending_ret = None;
        }
        if !(per_inode && self.locks.is_enabled()) {
            self.sync()?;
        }
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let per = u64::from(tess_format::inomap::INOS_PER_REGION);
        let n_regions = geo.n_ino_regions;
        // A repair visits the inodes on the missed-update lists (§12.7).
        let scope = match fix {
            super::bmap::MetaFix::Repair(d) => self.repair_scope(d),
            _ => None,
        };
        // A repair of a user inode's metadata needs only that inode's tokens
        // (§12.7): its object token keeps every other node from changing
        // its blocks (one that held it in XW committed when giving it up),
        // and its record token covers the pointers. System files and the
        // other fixes need the barrier. A repair under the barrier for
        // every step made the job, the other nodes' work and the other
        // nodes' chunks of the job hand the barrier back and forth, every
        // node dropping its cache each time: a repair under load stalled.
        // (Repair(0) is a change of metadata copies: under the barrier,
        // which the kernel holds for it; an inode token wanted under it
        // waited for a node that needs the barrier to give it up, and the
        // job failed with EIO, release5.)
        // Each inode in its own transaction: a token it needs restarts only
        // that inode's work (one transaction for a step of 16 restarted
        // from the first inode at each new token, held the mount lock
        // past 20 s and revokes waited, wi11).
        let use_repair_pass = per_inode
            && (self.locks.is_enabled() || matches!(fix, super::bmap::MetaFix::MoveOff(_)));
        let (r, mutated) = if use_repair_pass {
            match self.repair_pass(fix, from, to, max, scope.as_ref()) {
                Ok(v) => v,
                Err(
                    e @ (FsError::Need
                    | FsError::NeedCommit
                    | FsError::NeedTok
                    | FsError::NeedDrain
                    | FsError::NeedAlloc),
                ) => return Err(e),
                Err(e) => {
                    self.miss.clear_repair_step_state();
                    return Err(e);
                }
            }
        } else {
            self.run(|c| {
                if c.locks.is_enabled() && !per_inode {
                    c.need(barrier_key(), Mode::Xw)?;
                }
                let mut copies = 0;
                let mut done = 0;
                let first_r = u32::try_from(from / per).unwrap_or(u32::MAX);
                for r in first_r..n_regions {
                    for (ino, _) in c.ino_states(r)? {
                        if ino < from || ino == 0 {
                            continue;
                        }
                        if ino >= to {
                            return Ok(((copies, None), c.tx.has_writes()));
                        }
                        if done == max {
                            return Ok(((copies, Some(ino)), c.tx.has_writes()));
                        }
                        if scope.as_ref().is_some_and(|s| !s.contains(&ino)) {
                            continue;
                        }
                        if c.locks.is_enabled() && per_inode {
                            if ino < sysino::FIRST_USER {
                                c.need(barrier_key(), Mode::Xw)?;
                            } else {
                                c.need(TokenKey::InodeObj { ino }, Mode::Ro)?;
                            }
                        }
                        copies += c.repair_meta_of(ino, fix)?;
                        done += 1;
                    }
                }
                Ok(((copies, None), c.tx.has_writes()))
            })?
        };
        // The copies are durable before the pointers to added ones reach
        // the journal. In-place rewrites of an existing copy on a recovering
        // disk (`!mutated`) change no pointers and are not read until the
        // repair completes, so coalesce their disk flushes to once per chunk
        // (`r.1.is_none()`) instead of flushing after every 64 KiB block
        // under `meta_rwsem` (§12.7, §18.2).
        if r.0 > 0 {
            if let super::bmap::MetaFix::Repair(disk) = fix
                && disk != 0
                && !mutated
            {
                if r.1.is_none() {
                    self.miss.repair_unflushed = None;
                    self.queue.push_back(IoReq::Flush { disk });
                } else {
                    self.miss.repair_unflushed = Some(disk);
                }
            } else {
                self.miss.repair_unflushed = None;
                for d in 1..=self.disks.len() as u32 {
                    self.queue.push_back(IoReq::Flush { disk: d });
                }
            }
        } else if r.1.is_none()
            && let Some(disk) = self.miss.repair_unflushed.take()
        {
            self.queue.push_back(IoReq::Flush { disk });
        }
        self.miss.repair_pending_ret = Some(super::missed::RepairPending {
            fix,
            from,
            to,
            ret: r,
            mutated,
        });
        self.meta_pass_finish(fix, from, per_inode, r, mutated)
    }

    /// Allocated user inodes in `from..to` (at most `max`), windowed so
    /// one `TESS_RUN` call never exceeds half the cache or 16 inode
    /// regions (§18.2). `next` is `None` once `to` or the end of the inode
    /// map is reached.
    pub fn inodes_from_window(
        &mut self,
        from: u64,
        to: u64,
        max: usize,
    ) -> Result<(Vec<u64>, Option<u64>), FsError> {
        self.inodes_window(from.max(super::geo::sysino::FIRST_USER), to, max)
    }

    /// [`Fs::inodes_from_window`] merged with snapshot-only user inodes in
    /// `from..to` (for `EMPTY_DISK` jobs when snapshots exist, §18.3).
    pub fn empty_disk_inodes_window(
        &mut self,
        from: u64,
        to: u64,
        max: usize,
    ) -> Result<(Vec<u64>, Option<u64>), FsError> {
        let from = from.max(super::geo::sysino::FIRST_USER);
        let (live, live_next) = self.inodes_window(from, to, max)?;
        let has_snaps = self.geo.as_ref().is_some_and(|g| !g.snaps.is_empty());
        if !has_snaps {
            return Ok((live, live_next));
        }
        let end = live_next.unwrap_or(to);
        let snaps = self.run(|c| c.snap_inodes_in_range(from, end, max.saturating_add(1)))?;
        let mut out = Vec::new();
        let mut li = 0usize;
        let mut si = 0usize;
        while let Some(ino) = match (live.get(li).copied(), snaps.get(si).copied()) {
            (Some(a), Some(b)) if a < b => {
                li += 1;
                Some(a)
            }
            (Some(a), Some(b)) if b < a => {
                si += 1;
                Some(b)
            }
            (Some(a), Some(_)) => {
                li += 1;
                si += 1;
                Some(a)
            }
            (Some(a), None) => {
                li += 1;
                Some(a)
            }
            (None, Some(b)) => {
                si += 1;
                Some(b)
            }
            (None, None) => None,
        } {
            if out.len() == max {
                return Ok((out, Some(ino)));
            }
            out.push(ino);
        }
        Ok((out, live_next))
    }

    /// [`Fs::inodes_from_window`] including system inodes (`1..`).
    pub fn inodes_window(
        &mut self,
        from: u64,
        to: u64,
        max: usize,
    ) -> Result<(Vec<u64>, Option<u64>), FsError> {
        self.ready()?;
        if max == 0 || from >= to {
            return Ok((Vec::new(), None));
        }
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let per = u64::from(tess_format::inomap::INOS_PER_REGION);
        let n_reg = geo.n_ino_regions;
        let limit = to.min(u64::from(n_reg) * per);
        if from >= limit {
            return Ok((Vec::new(), None));
        }
        let first_r = u32::try_from(from / per).unwrap_or(u32::MAX);
        let stop_r = u32::try_from((limit - 1) / per)
            .unwrap_or(u32::MAX - 1)
            .saturating_add(1)
            .min(n_reg);
        let max_r = ((self.cache.cap() / 2) >> geo.block_shift).clamp(1, 16) as u32;
        let end_r = first_r.saturating_add(max_r).min(stop_r);
        self.run(|c| {
            let mut out = Vec::new();
            for r in first_r..end_r {
                for (ino, _) in c.ino_states(r)? {
                    if ino < from || ino == 0 {
                        continue;
                    }
                    if ino >= limit {
                        return Ok((out, None));
                    }
                    out.push(ino);
                    if out.len() == max {
                        let next = ino.checked_add(1).filter(|&nx| nx < limit);
                        return Ok((out, next));
                    }
                }
            }
            let next = (end_r < stop_r).then_some(u64::from(end_r) * per);
            Ok((out, next))
        })
    }

    /// Allocated inodes from `from`, at most `max`: the work list of a
    /// job chunk (§18.2).
    pub fn inodes_from(&mut self, from: u64, max: usize) -> Result<Vec<u64>, FsError> {
        let from = from.max(super::geo::sysino::FIRST_USER);
        self.inodes_any_from(from, max)
    }

    /// [`Fs::inodes_from`] with the system files too (a replica compare
    /// covers their blocks).
    pub fn inodes_any_from(&mut self, from: u64, max: usize) -> Result<Vec<u64>, FsError> {
        self.ready()?;
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let per = u64::from(tess_format::inomap::INOS_PER_REGION);
        let first_r = u32::try_from(from / per).unwrap_or(u32::MAX);
        let n = geo.n_ino_regions;
        self.run(|c| {
            let mut out = Vec::new();
            for r in first_r..n {
                for (ino, _) in c.ino_states(r)? {
                    if ino >= from && ino != 0 {
                        out.push(ino);
                        if out.len() == max {
                            return Ok(out);
                        }
                    }
                }
            }
            Ok(out)
        })
    }

    /// Change the state of disk `index` in the disk table (§18.2): `Ready`
    /// → `Emptying` stops allocation on it, `Emptying` → `Removed` once it
    /// holds no blocks. Needs the barrier token in `XW`, so every node
    /// re-reads the disk table before its next operation. Only data-only
    /// disks outside the descriptor set can be emptied, and only if their
    /// pool keeps another disk.
    pub fn set_disk_status(
        &mut self,
        index: u32,
        status: tess_format::desc::DiskStatus,
    ) -> Result<(), FsError> {
        use tess_format::desc::{DiskStatus, DiskUsage};
        self.ready()?;
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let d = *geo.disk(index)?;
        // Repeated calls (the embedder retries after a missing read) must
        // not change anything again: a reload each time never ended.
        if d.status == status {
            return Ok(());
        }
        let down = self.alloc.down_snapshot();
        let other = |u: Use| {
            geo.disks.iter().any(|x| {
                x.index != index
                    && x.status == DiskStatus::Ready
                    && !down.contains(&x.index)
                    && x.takes(u)
            })
        };
        let ok = match (d.status, status) {
            (DiskStatus::Ready, DiskStatus::Emptying) => {
                // Its data and metadata need somewhere to go; version-chain
                // relocation moves snapshot-shared blocks too (§18.3).
                (d.usage == DiskUsage::MetadataOnly || other(Use::Data(d.pool)))
                    && (d.usage == DiskUsage::DataOnly || other(Use::Meta))
                    // The descriptor set keeps a majority elsewhere.
                    && geo
                        .disks
                        .iter()
                        .filter(|x| x.index != index && x.status == DiskStatus::Ready)
                        .count()
                        > 0
            }
            (DiskStatus::Emptying, DiskStatus::Ready | DiskStatus::Removed) => true,
            _ => false,
        };
        if !ok {
            return Err(FsError::Inval);
        }
        let ta = self.desc.as_ref().ok_or(FsError::Stale)?.disk_table;
        if status == DiskStatus::Removed && self.disk_used(index)? > 0 {
            return Err(FsError::NotEmpty);
        }
        self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let exp = tess_format::block::Expect {
                block_type: BlockType::DiskTab,
                fs_id_lo: c.geo.fs_id_lo,
                owner_ino: sysino::DISKTAB,
                owner_gen: 1,
                logical: 0,
            };
            c.block_mut(&ta, &exp, |pl| {
                let mut v: Vec<DiskEntry> = Vec::new();
                decode_table::<DiskEntry>(pl, &mut |_, e| {
                    v.push(e);
                    Ok(())
                })?;
                let e = v.get_mut(index as usize - 1).ok_or(FsError::Corrupt)?;
                e.status = status;
                encode_table(pl, v.iter())?;
                Ok(())
            })
        })?;
        self.sync()?;
        if let Some(g) = self
            .geo
            .as_mut()
            .and_then(|g| g.disks.iter_mut().find(|x| x.index == index))
        {
            g.status = status;
        }
        // Free space counts `Ready` disks only.
        self.reload = true;
        self.miss.repair_region = None;
        // The descriptor set leaves a disk that is emptied (ready disks
        // only take it), still under the barrier.
        if status == DiskStatus::Emptying && self.desc_disks().contains(&index) {
            let n = self.desc.as_ref().ok_or(FsError::Stale)?.n_disks;
            self.write_descriptor(n, false)?;
        }
        Ok(())
    }

    /// Blocks of disk `index` in use, apart from its descriptor area
    /// (alloc map; frees of other nodes count once they committed).
    pub fn disk_used(&mut self, index: u32) -> Result<u64, FsError> {
        self.ready()?;
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let d = *geo.disk(index)?;
        let reserve = super::mkfs::DESC_AREA.div_ceil(geo.block_size() as u64);
        let free = self.run(|c| c.count_free_disks(&[index]))?;
        Ok(d.n_blocks.saturating_sub(free).saturating_sub(reserve))
    }

    /// Blocks and free blocks of pool `pool` (O(disks) from the live
    /// allocation-manager summary or mount-counted local deltas, matching
    /// [`Self::statfs`] without scanning allocation maps or dropping clean
    /// metadata cache entries; falls back to [`Self::pool_stats_exact`] if a
    /// disk in `pool` has no live count).
    pub fn pool_stats(&mut self, pool: u16) -> Result<(u64, u64), FsError> {
        self.ready()?;
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let mut has_disk = false;
        let mut total = 0u64;
        let mut free = Some(0u64);
        for d in geo.disks.iter().filter(|d| d.pool == pool) {
            has_disk = true;
            total = total.saturating_add(d.n_blocks);
            if let Some(acc) = free {
                free = self
                    .alloc
                    .with_mgr(|m| m.disk_free(d.index))
                    .or_else(|| {
                        (!self.locks.is_enabled()).then(|| {
                            self.alloc
                                .disk_free_estimate(d.index)
                                .saturating_add(self.alloc.n_quarantined_disk(d.index))
                        })
                    })
                    .map(|f| acc.saturating_add(f));
            }
        }
        if !has_disk {
            return Err(FsError::Inval);
        }
        if let Some(free) = free {
            return Ok((total, free));
        }
        self.pool_stats_exact(pool)
    }

    /// Blocks and free blocks of pool `pool` counted directly from every
    /// allocation-map segment (a statistic: maps are read without tokens).
    pub fn pool_stats_exact(&mut self, pool: u16) -> Result<(u64, u64), FsError> {
        self.ready()?;
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let disks: Vec<u32> = geo
            .disks
            .iter()
            .filter(|d| d.pool == pool)
            .map(|d| d.index)
            .collect();
        if disks.is_empty() {
            return Err(FsError::Inval);
        }
        let total = geo
            .disks
            .iter()
            .filter(|d| d.pool == pool)
            .map(|d| d.n_blocks)
            .sum();
        let locking = self.locks.is_enabled();
        self.locks.set_enabled(false);
        let r = self.run(|c| c.count_free_disks(&disks));
        self.locks.set_enabled(locking);
        if !matches!(r, Err(FsError::Need)) {
            self.cache.drop_clean();
        }
        Ok((total, r?))
    }

    /// Up to `max` orphans (inodes with no links still allocated: freed
    /// by the last node using them, or left by a crash) with numbers at
    /// or after `from`, from the inode maps (§10.3, I.10).
    pub fn orphans(&mut self, mut from: u64, max: usize) -> Result<Vec<u64>, FsError> {
        let mut out = Vec::new();
        while out.len() < max {
            let (batch, next, done) = self.orphans_step(from, max - out.len())?;
            out.extend(batch);
            if done {
                break;
            }
            from = next;
        }
        Ok(out)
    }

    /// Bounded 16-region window of [`Self::orphans`]: returns `(found, next_ino, done)`.
    pub fn orphans_step(
        &mut self,
        from: u64,
        max: usize,
    ) -> Result<(Vec<u64>, u64, bool), FsError> {
        self.ready()?;
        let per = u64::from(tess_format::inomap::INOS_PER_REGION);
        let first_r = u32::try_from(from / per).unwrap_or(u32::MAX);
        let n = self.geo.as_ref().ok_or(FsError::Stale)?.n_ino_regions;
        if first_r >= n || max == 0 {
            return Ok((Vec::new(), u64::from(n) * per, true));
        }
        let end_r = first_r.saturating_add(16).min(n);
        self.run(|c| {
            let mut out = Vec::new();
            for r in first_r..end_r {
                for ino in c.ino_flagged_from(r, from)? {
                    let d = c.inode(ino)?;
                    if d.nlink == 0 && d.flags & inode::iflags::ORPHAN != 0 {
                        out.push(ino);
                        if out.len() == max {
                            return Ok((out, ino + 1, false));
                        }
                    }
                }
            }
            Ok((out, u64::from(end_r) * per, end_r >= n))
        })
    }

    /// Release an inode with no links: free its blocks and the inode.
    pub fn free_inode(&mut self, ino: u64) -> Result<(), FsError> {
        self.free_inode_gen(ino, 0)
    }

    /// [`Fs::free_inode`] checking `expected_gen` when non-zero (§10.4).
    pub fn free_inode_gen(&mut self, ino: u64, expected_gen: u32) -> Result<(), FsError> {
        self.ready()?;
        let unit = self.freeing(|f| f.free_inode_in(ino, expected_gen))?;
        if let Some(k) = unit
            && self.locks.is_enabled()
        {
            let mut shed = self.shed.lock();
            if shed.len() < SHED_MAX {
                shed.insert(k);
            }
        }
        Ok(())
    }

    /// A directory metanode unlinked `ino` (`nlink` 0) for another node,
    /// which frees it (§9.8): give its record unit back with those
    /// [`Fs::free_inode`] freed whole ([`Fs::shed_ready`]). Kept, that
    /// node's reaper revoked the units from here one at a time, each a
    /// commit and checkpoint; given back after one for them all, its
    /// requests find them free.
    pub fn give_back(&mut self, ino: u64) {
        let Some(geo) = self.geo.as_ref() else {
            return;
        };
        if self.locks.is_enabled() {
            let mut shed = self.shed.lock();
            if shed.len() < SHED_MAX {
                shed.insert(TokenKey::InodeRec {
                    unit: geo.rec_unit(ino),
                });
            }
        }
    }

    /// Free `ino`; returns the key of its record unit if every record of
    /// it is free now.
    fn free_inode_in(&mut self, ino: u64, expected_gen: u32) -> Result<Option<TokenKey>, FsError> {
        self.run(|c| Self::do_free_inode(c, ino, expected_gen))
    }

    fn do_free_inode(
        c: &mut Ctx<'_, L>,
        ino: u64,
        expected_gen: u32,
    ) -> Result<Option<TokenKey>, FsError> {
        c.rec_for_change(ino)?;
        let d = c.inode_gen(ino, expected_gen)?;
        if d.nlink != 0 {
            return Err(FsError::Inval);
        }
        // An inline-data tail holds bytes, not block pointers.
        if d.flags & inode::iflags::INLINE_DATA == 0 {
            c.truncate_blocks(ino, 0)?;
        }
        c.free_xattr_block(ino)?;
        let mut d = c.inode(ino)?;
        d.mode = 0;
        d.size = 0;
        d.levels = 0;
        d.flags = 0;
        d.xattr_len = 0;
        c.put_inode(ino, &d)?;
        let rec = c.rec_mut(ino)?;
        inode::tail_mut(rec)?.fill(0);
        inode::reseal_record(rec)?;
        c.free_ino(ino)?;
        // The unit is cached and held in XW now: its other records
        // cost no I/O nor token. One that does not read clean counts
        // as used (its unit is kept).
        let per = (c.geo.sub_size() / c.geo.inode_size as u64).max(1);
        let first = ino - ino % per;
        for n in (first..first + per).filter(|n| *n != ino) {
            let used = match inode::read_record(c.rec(n)?, n) {
                Ok(None) => false,
                Ok(Some(d)) => !d.is_free(),
                Err(_) => true,
            };
            if used {
                return Ok(None);
            }
        }
        Ok(c.rec_key(ino))
    }

    /// The units of [`Fs::free_inode`] whose tokens can go back now,
    /// dropped from the cache and forgotten as held here (as a revoke to
    /// `Nl` would): each is clean and in no replay of this journal
    /// ([`Fs::revoke_needs_commit`]), and `can_go` (held in XW, unpinned,
    /// no revoke under way). Returns them and how many others wait for a
    /// commit and checkpoint; those not held, or in use again, are
    /// forgotten.
    pub fn shed_ready(&mut self, can_go: impl Fn(&TokenKey) -> bool) -> (Vec<TokenKey>, usize) {
        let mut go = Vec::new();
        let mut wait = alloc::collections::BTreeSet::new();
        // What holds for every key is asked once: it walks the whole cache,
        // and asked per key (up to SHED_MAX of them, under the node's lock
        // that also receives every message) it held the node off the wire
        // long enough for its peers to count it down (24 h soak, round 5).
        // Dropping clean units (`tok_changed` to `Nl`) leaves it as it was.
        let all = self.all_need_commit();
        let prev = core::mem::take(&mut *self.shed.lock());
        for k in prev {
            if !can_go(&k) {
                continue;
            }
            if all || self.failed || self.key_needs_commit(&k) || self.tok_reads_pending(&k) {
                wait.insert(k);
            } else if self.tok_changed(k, Mode::Nl).is_ok() {
                go.push(k);
            }
        }
        let n = wait.len();
        *self.shed.lock() = wait;
        (go, n)
    }

    pub fn setattr(&mut self, ino: u64, s: SetAttr, now: Ts) -> Result<Attr, FsError> {
        self.ready()?;
        if s.size.is_some() {
            return self.freeing(|f| f.setattr_in(ino, s, now));
        }
        self.setattr_in(ino, s, now)
    }

    #[inline(never)]
    fn setattr_size_step(
        c: &mut Ctx<'_, L>,
        ino: u64,
        d: &mut DiskInode,
        size: u64,
        truncate: bool,
    ) -> Result<Option<(usize, usize)>, FsError> {
        if d.is_dir() {
            return Err(FsError::IsDir);
        }
        let bs = if d.mode & mode::S_IFMT == mode::S_IFREG {
            c.geo.data_block_size()
        } else {
            c.geo.block_size() as u64
        };
        let mut zero_inline_from = None;
        if d.flags & inode::iflags::INLINE_DATA != 0 && d.mode & mode::S_IFMT == mode::S_IFREG {
            let cap = inode::inline_capacity(c.geo.inode_size, d.xattr_len);
            if size <= cap as u64 {
                if truncate || size < d.size {
                    zero_inline_from = Some((size as usize, cap));
                }
                d.size = size;
            } else {
                let d_sub = c.geo.data_block_sys_subs();
                let want0 = if d.size == 0 {
                    0
                } else if !c.has_subblocks || size >= bs {
                    d_sub
                } else {
                    c.tail_want_nsub(size)
                };
                c.promote_inline(ino, want0)?;
                *d = c.inode(ino)?;
                d.size = size;
            }
        } else {
            // A truncate frees the blocks past the new end whatever
            // the recorded size: the embedder's size reaches the
            // record only with the inode's writeback, after its data
            // blocks were mapped, so the record may still show a
            // smaller size than the data written (§11.4).
            if truncate || size < d.size {
                c.truncate_blocks(ino, size.div_ceil(bs))?;
                if !size.is_multiple_of(bs) {
                    // Zeroed in place: not in a block a snapshot
                    // shares (§16.1).
                    c.cow_path(ino, size / bs, true)?;
                }
                if !size.is_multiple_of(bs)
                    && let Some(m) = c.bmap(ino, size / bs, Create::No)?
                    && !m.unwritten
                {
                    let ptr_bytes = u64::from(m.ptr.nsub) * c.geo.sub_size();
                    let at = size % bs;
                    if at < ptr_bytes {
                        let had_csum = m.ptr.flags & tess_format::addr::ptr_flags::HAS_CSUM != 0;
                        let p = c.write_ptr(ino, size / bs, &m.ptr)?;
                        let (loc, alt) = c.locs(&p)?;
                        let l = Loc::new(loc.disk, loc.off + at);
                        if had_csum {
                            c.tx.x()
                                .post_zero
                                .push((l, alt.shifted(at), ptr_bytes - at));
                        } else {
                            c.tx.zero.push((l, alt.shifted(at), ptr_bytes - at));
                        }
                        c.tx.x().owners.push((l, ino, size / bs));
                    }
                }
                *d = c.inode(ino)?;
                if size == 0
                    && c.has_subblocks
                    && d.mode & mode::S_IFMT == mode::S_IFREG
                    && c.next_mapped(ino, 0)?.is_none()
                {
                    let cap = inode::inline_capacity(c.geo.inode_size, d.xattr_len);
                    d.flags |= inode::iflags::INLINE_DATA;
                    d.levels = 0;
                    zero_inline_from = Some((0, cap));
                }
            }
            d.size = size;
        }
        Ok(zero_inline_from)
    }

    fn setattr_in(&mut self, ino: u64, s: SetAttr, now: Ts) -> Result<Attr, FsError> {
        let has_tiering = self.has_tiering();
        let heat_period_mins = self.heat_period_mins;
        let heat_loss_pct = self.heat_loss_pct;
        self.run(|c| Self::do_setattr(c, ino, s, now, has_tiering, heat_period_mins, heat_loss_pct))
    }

    #[allow(clippy::too_many_arguments)]
    fn do_setattr(
        c: &mut Ctx<'_, L>,
        ino: u64,
        s: SetAttr,
        now: Ts,
        has_tiering: bool,
        heat_period_mins: u32,
        heat_loss_pct: u8,
    ) -> Result<Attr, FsError> {
        let mut d = c.inode_gen(ino, s.expected_gen)?;
        let mut s = s;
        let mut grow_changed = false;
        if s.grow {
            if s.size.is_some_and(|x| x > d.size) {
                grow_changed = true;
            }
            s.size = s.size.map(|x| x.max(d.size));
            let later = |t: Option<Ts>, old: Ts| {
                t.map(|t| {
                    if (t.sec, t.nsec) > (old.sec, old.nsec) {
                        t
                    } else {
                        old
                    }
                })
            };
            if s.mtime
                .is_some_and(|t| (t.sec, t.nsec) > (d.mtime.sec, d.mtime.nsec))
            {
                grow_changed = true;
            }
            if s.ctime
                .is_some_and(|t| (t.sec, t.nsec) > (d.ctime.sec, d.ctime.nsec))
            {
                grow_changed = true;
            }
            s.mtime = later(s.mtime, d.mtime);
            s.ctime = later(s.ctime, d.ctime);
        }
        let mut zero_inline_from = None;
        if let Some(size) = s.size {
            zero_inline_from = Self::setattr_size_step(c, ino, &mut d, size, s.truncate)?;
        }
        if let Some(m) = s.mode {
            d.mode = (d.mode & mode::S_IFMT) | (m & !mode::S_IFMT);
        }
        if let Some(u) = s.uid {
            d.uid = u;
        }
        if let Some(g) = s.gid {
            d.gid = g;
        }
        if let Some(t) = s.atime {
            d.atime = t;
        }
        if let Some(t) = s.mtime {
            d.mtime = t;
        }
        if let Some(fl) = s.flags {
            use tess_format::inode::iflags::USER;
            if fl & !USER != 0 {
                return Err(FsError::Inval);
            }
            d.flags = (d.flags & !USER) | fl;
        }
        if s.bump_heat
            && has_tiering
            && heat_period_mins > 0
            && d.mode & mode::S_IFMT == mode::S_IFREG
            && let Some((h, per)) = crate::policy::bump_heat(
                d.heat,
                d.heat_period,
                now.sec,
                heat_period_mins,
                heat_loss_pct,
            )
        {
            d.heat = h;
            d.heat_period = per;
        }
        // An access time or heat update alone is no change of the
        // inode: ctime stays.
        let atime_only = (s.atime.is_some() || s.bump_heat)
            && s.mode.is_none()
            && s.uid.is_none()
            && s.gid.is_none()
            && s.size.is_none()
            && s.mtime.is_none()
            && s.ctime.is_none()
            && s.flags.is_none();
        if !atime_only {
            if s.grow {
                if grow_changed {
                    d.ctime = match s.ctime {
                        Some(ct) if (ct.sec, ct.nsec) > (d.ctime.sec, d.ctime.nsec) => ct,
                        Some(_) => d.ctime,
                        None => super::mono_ctime(d.ctime, now),
                    };
                    d.change_count += 1;
                }
            } else {
                d.ctime = super::mono_ctime(d.ctime, s.ctime.unwrap_or(now));
                d.change_count += 1;
            }
        }
        c.put_inode(ino, &d)?;
        if let Some((from, cap)) = zero_inline_from
            && from < cap
        {
            let rec = c.rec_mut(ino)?;
            let tail = inode::tail_mut(rec)?;
            tail.get_mut(from..cap).ok_or(FsError::Corrupt)?.fill(0);
            inode::reseal_record(rec)?;
        }
        Ok(attr(ino, &d, c.geo))
    }

    /// Map logical block `logical` of a regular file for the data path.
    /// Returns `(loc of the block, newly allocated)`; with `create`, holes
    /// are allocated and queued for zeroing (run the queued I/O before
    /// writing data into the block).
    pub fn map(
        &mut self,
        ino: u64,
        logical: u64,
        create: bool,
    ) -> Result<Option<(Loc, bool)>, FsError> {
        let how = if create { Create::Data } else { Create::No };
        Ok(self.map_copies(ino, logical, how)?.map(|(l, _, b)| (l, b)))
    }

    /// Token keys of the inodes this node's next creates will likely use
    /// (`n` inodes looked at): record unit, and with `files` the open,
    /// object and range keys of each, for token prefetch. A directory's
    /// metanode creating files for other nodes (§9.8) leaves `files`
    /// out: the node that asked uses the file, and would take those keys
    /// back from it; the record units are that node's (the last create's
    /// slot), the ones the next create for it takes. Nothing on a read-only, failed or unshared mount, or
    /// without the maps cached.
    /// Lightweight read-only cache probe on `&self` (§11.2): skips
    /// `prepare_run`, allocator-cursor cloning, `tx_commit_sem`, and
    /// `finish_run`, using a discarded local `OpCtx` so probes never touch
    /// shared `want_tok` or dirty state.
    #[inline(never)]
    fn run_probe_dyn(&self, f: &mut dyn FnMut(&mut Ctx<'_, L>)) {
        if self.shut || self.stage != Stage::Ready {
            return;
        }
        let Some(geo) = self.geo.as_ref() else {
            return;
        };
        if self.locks.is_enabled() && !self.locks.covers(&barrier_key(), Mode::Ro) {
            return;
        }
        let mut op = alloc::boxed::Box::new(OpCtx::default());
        let mut c = Ctx {
            geo,
            cache: &self.cache,
            alloc: &self.alloc,
            locks: &self.locks,
            op: Some(&mut op),
            folding: false,
            slot: self.slot,
            view: None,
            snap_recs: Vec::new(),
            snap_dead: Vec::new(),
            tx: alloc::boxed::Box::default(),
            ifile_changed: false,
            repair_win: None,
            repair_next: None,
            has_fileset_links: self.has_fileset_links(),
            has_subblocks: self.has_subblocks(),
            has_dir_inline: self.has_dir_inline(),
            freeing: false,
            data_nospace: false,
            alloc_seed: 0,
            dead_index: None,
        };
        f(&mut c);
    }

    fn run_probe<R>(&self, f: impl FnOnce(&mut Ctx<'_, L>) -> R) -> Option<R> {
        let mut f = Some(f);
        let mut out = None;
        self.run_probe_dyn(&mut |c| {
            if let Some(f) = f.take() {
                out = Some(f(c));
            }
        });
        out
    }

    pub fn next_inode_keys(&self, n: usize, files: bool) -> Vec<TokenKey> {
        self.next_inode_keys_near(n, files, None)
    }

    pub fn next_inode_keys_near(
        &self,
        n: usize,
        files: bool,
        target_unit: Option<u64>,
    ) -> Vec<TokenKey> {
        if !self.locks.is_enabled()
            || self.failed
            || self.is_read_only()
            || self.stage != Stage::Ready
        {
            return Vec::new();
        }
        // The inode maps are read under their tokens, held already.
        let slot = self.ino_slot;
        self.run_probe(|c| {
            let inos = c.next_inodes_near(n, slot, target_unit);
            let mut keys: Vec<TokenKey> = Vec::new();
            let mut unit = None;
            for ino in inos {
                // Its record unit (shared by neighbours), then what a new
                // file's open, writes and unlink take: nobody else uses an
                // inode before it is allocated.
                if let Some(k) = c.rec_key(ino)
                    && unit != Some(k)
                {
                    unit = Some(k);
                    keys.push(k);
                }
                if files {
                    keys.push(TokenKey::Open { ino });
                    keys.push(TokenKey::InodeObj { ino });
                    keys.push(TokenKey::Range { ino });
                }
            }
            keys
        })
        .unwrap_or_default()
    }

    /// Distinct `InodeRec` unit ids (up to `max`, starting with `victim_ino`'s
    /// unit) of entries in `dir`'s cached directory blocks for which `held_xw`
    /// is false (§9.8). Pure cache probe on `&self`: queues no I/O and takes no tokens.
    pub fn dir_unlink_units(
        &self,
        dir: u64,
        victim_ino: u64,
        max: usize,
        held_xw: impl Fn(u64) -> bool,
    ) -> Vec<u64> {
        if !self.locks.is_enabled()
            || self.failed
            || self.is_read_only()
            || self.stage != Stage::Ready
            || max == 0
        {
            return Vec::new();
        }
        let Some(geo) = self.geo.as_ref() else {
            return Vec::new();
        };
        let u0 = geo.rec_unit(victim_ino);
        if held_xw(u0) {
            return Vec::new();
        }
        let mut out = alloc::vec![u0];
        if max == 1 {
            return out;
        }
        self.run_probe(|c| {
            for ino in c.dir_cached_inos(dir, 256) {
                let u = c.geo.rec_unit(ino);
                if !held_xw(u) && !out.contains(&u) {
                    out.push(u);
                    if out.len() >= max {
                        break;
                    }
                }
            }
        });
        out
    }

    /// Read-token piggybacking candidates when fetching `TokenKey::InodeRec { unit }`
    /// in `Mode::Ro` (§9.3): unheld `InodeRec(RO)` units of entries in the active
    /// directory (plus subdirectory `InodeObj(RO)` keys), followed by unheld
    /// `InodeRec(RO)` units of the same 64 KiB inode-file block so strip read
    /// coalescing (`prefetch_recs`) merges the block into one I/O.
    pub fn ro_inorec_keys(
        &self,
        unit: u64,
        max: usize,
        held_ro: impl Fn(&TokenKey) -> bool,
    ) -> Vec<TokenKey> {
        if !self.locks.is_enabled() || self.failed || self.stage != Stage::Ready || max == 0 {
            return Vec::new();
        }
        let Some((sub, isz, ipb)) = self
            .geo
            .as_ref()
            .map(|g| (g.sub_size(), g.inode_size as u64, g.inodes_per_block()))
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let dir = self.active_ro_dir.load(Ordering::Relaxed);
        if dir != 0 {
            self.run_probe(|c| {
                for (ino, ftype) in c.dir_cached_entries(dir, 128) {
                    let u = c.geo.rec_unit(ino);
                    let rk = TokenKey::InodeRec { unit: u };
                    if u != unit && !held_ro(&rk) && !out.contains(&rk) {
                        out.push(rk);
                        if out.len() >= max {
                            break;
                        }
                    }
                    if ftype == tess_format::dir::ftype::DIR && out.len() * 2 < max {
                        let ok = TokenKey::InodeObj { ino };
                        if !held_ro(&ok) && !out.contains(&ok) {
                            out.push(ok);
                            if out.len() >= max {
                                break;
                            }
                        }
                    }
                }
            });
        }
        if out.len() < max {
            let per_unit = (sub / isz).max(1);
            let units_per_blk = (ipb / per_unit).max(1);
            let blk_u0 = (unit / units_per_blk) * units_per_blk;
            for u in blk_u0..blk_u0 + units_per_blk {
                if out.len() >= max {
                    break;
                }
                if u == unit || u * per_unit < sysino::FIRST_USER {
                    continue;
                }
                let rk = TokenKey::InodeRec { unit: u };
                if !held_ro(&rk) && !out.contains(&rk) {
                    out.push(rk);
                }
            }
        }
        out
    }

    /// Read-token piggybacking candidates when opening regular file `ino` in
    /// `dir` read-only (`Mode::Ro`, §9.3): `Range { ino }` first, then sibling
    /// regular files' `Open` and `Range` keys from `dir`'s cached entries.
    pub fn ro_open_keys(
        &self,
        dir: u64,
        ino: u64,
        max: usize,
        held_ro: impl Fn(&TokenKey) -> bool,
    ) -> Vec<TokenKey> {
        if !self.locks.is_enabled() || self.failed || self.stage != Stage::Ready || max == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let self_range = TokenKey::Range { ino };
        if !held_ro(&self_range) {
            out.push(self_range);
        }
        if dir != 0 && out.len() < max {
            self.run_probe(|c| {
                for (sib, ftype) in c.dir_cached_entries(dir, 64) {
                    if sib == ino || ftype != tess_format::dir::ftype::REG {
                        continue;
                    }
                    for k in [TokenKey::Open { ino: sib }, TokenKey::Range { ino: sib }] {
                        if !held_ro(&k) && !out.contains(&k) {
                            out.push(k);
                            if out.len() >= max {
                                return;
                            }
                        }
                    }
                }
            });
        }
        out
    }

    /// Representative inode numbers from `dir`'s cached entries (at most one per
    /// distinct `InodeRec` unit, up to `max`) whose `InodeRec` subblock is not
    /// yet resident in `self.cache` (`DirPrefetch`, §11.5). Pure cache probe.
    pub fn dir_uncached_inos(&self, dir: u64, max: usize) -> Vec<u64> {
        if !self.locks.is_enabled() || self.failed || self.stage != Stage::Ready || max == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut units = Vec::new();
        self.run_probe(|c| {
            let ipb = c.geo.inodes_per_block();
            for (ino, _) in c.dir_cached_entries(dir, 256) {
                let u = c.geo.rec_unit(ino);
                if units.contains(&u) {
                    continue;
                }
                let cached = (ino < ipb || c.cache.ifile_contains(ino / ipb))
                    && c.inode_loc(ino).is_ok_and(|(loc, _)| c.cache.contains(loc));
                if !cached {
                    units.push(u);
                    out.push(ino);
                    if out.len() >= max {
                        break;
                    }
                }
            }
        });
        out
    }

    /// Up to `max` regular-file inode numbers after `after_ino` in `dir`'s
    /// cached entries for small-file sibling readahead (`DirPrefetch`, §11.5).
    /// Entries whose `InodeRec` is already cached with `size == 0` or
    /// `size > max_bytes` are skipped without I/O.
    pub fn dir_small_siblings(
        &self,
        dir: u64,
        after_ino: u64,
        max_bytes: u64,
        max: usize,
    ) -> Vec<u64> {
        if !self.locks.is_enabled() || self.failed || self.stage != Stage::Ready || max == 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.run_probe(|c| {
            let entries = c.dir_cached_entries(dir, 256);
            let start = entries
                .iter()
                .position(|(ino, _)| *ino == after_ino)
                .map_or(0, |idx| idx + 1);
            let ipb = c.geo.inodes_per_block();
            let head = entries.get(..start).unwrap_or(&[]);
            let tail = entries.get(start..).unwrap_or(&[]);
            for &(sib, ftype) in tail.iter().chain(head.iter()) {
                if sib == after_ino || ftype != tess_format::dir::ftype::REG {
                    continue;
                }
                if (sib < ipb || c.cache.ifile_contains(sib / ipb))
                    && let Ok((loc, _)) = c.inode_loc(sib)
                    && c.cache.contains(loc)
                    && c.locks.covers(
                        &TokenKey::InodeRec {
                            unit: c.geo.rec_unit(sib),
                        },
                        Mode::Ro,
                    )
                    && let Ok(d) = c.inode(sib)
                    && (d.size == 0 || d.size > max_bytes)
                {
                    continue;
                }
                out.push(sib);
                if out.len() >= max {
                    break;
                }
            }
        });
        out
    }

    /// [`Fs::map`] for a write of the whole block: no zeroing, the block
    /// stays unwritten (reads see zeroes) until [`Fs::written`]. The flag
    /// returned says whether it is unwritten.
    pub fn map_whole(&mut self, ino: u64, logical: u64) -> Result<Option<(Loc, bool)>, FsError> {
        Ok(self
            .map_copies(ino, logical, Create::Whole)?
            .map(|(l, _, b)| (l, b)))
    }

    /// [`Fs::map`] (`how`: `No`, `Data` or `Whole`) with the block's other
    /// copies (§12): data is written to every copy and read from any.
    pub fn map_copies(
        &mut self,
        ino: u64,
        logical: u64,
        how: Create,
    ) -> Result<Option<(Loc, Alts, bool)>, FsError> {
        let bs = self.block_size() as u32;
        Ok(self
            .map_copies_bytes(ino, logical, bs, how)?
            .map(|(l, a, _, f)| (l, a, f)))
    }

    /// [`Fs::map_copies`] needing `need_bytes` (`1..=block_size`) in `logical`:
    /// returns `(loc, alts, mapped_byte_len, flag)` (§10.2, §12).
    pub fn map_copies_bytes(
        &mut self,
        ino: u64,
        logical: u64,
        need_bytes: u32,
        how: Create,
    ) -> Result<Option<(Loc, Alts, u32, bool)>, FsError> {
        self.map_copies_bytes_gen(ino, 0, logical, need_bytes, how)
    }

    /// [`Fs::map_copies_bytes`] checking `expected_gen` when non-zero (§10.4).
    pub fn map_copies_bytes_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        logical: u64,
        need_bytes: u32,
        how: Create,
    ) -> Result<Option<(Loc, Alts, u32, bool)>, FsError> {
        if !matches!(how, Create::No | Create::Data | Create::Whole) {
            return Err(FsError::Inval);
        }
        self.ready()?;
        let mut copies = false;
        let r = self.run(|c| {
            let d = c.inode_gen(ino, expected_gen)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            let sub = c.geo.sub_size() as u32;
            let m = c.bmap_bytes(ino, logical, how, need_bytes)?;
            copies = m.as_ref().is_some_and(has_copies);
            match m {
                // `.3`: unwritten, so the caller calls `written` after.
                Some(m) if how == Create::Whole => {
                    let (l, a) = c.locs(&m.ptr)?;
                    let bytes = u32::from(m.ptr.nsub) * sub;
                    Ok(Some((l, a, bytes, m.unwritten)))
                }
                // Preallocated, never written: a hole to readers.
                Some(m) if m.unwritten => Ok(None),
                Some(m) => {
                    let (l, a) = c.locs(&m.ptr)?;
                    let bytes = u32::from(m.ptr.nsub) * sub;
                    Ok(Some((l, a, bytes, m.new)))
                }
                None => Ok(None),
            }
        })?;
        // A write to a block with copies: its intent first (§12.4a). A
        // whole block written into unwritten space needs none.
        if how != Create::No
            && copies
            && let Some((_, _, _, flag)) = &r
            && !(how == Create::Whole && *flag)
        {
            self.note_intents(ino, core::iter::once(logical))?;
        }
        Ok(r)
    }

    /// Data writes to blocks of `ino` with copies are about to be made:
    /// open their write intents, and if one is new queue a journal group
    /// listing them, which the embedder writes (and flushes) before it
    /// returns from this call, so before the data (§12.4a).
    fn note_intents(&mut self, ino: u64, blocks: impl Iterator<Item = u64>) -> Result<(), FsError> {
        let Some(j) = self.jnl.as_mut() else {
            return Ok(());
        };
        for b in blocks {
            j.note_write(ino, b);
        }
        if j.intents_pending() {
            // The group goes after the open commit's.
            if self.commit_open.is_some() {
                return Err(FsError::NeedCommit);
            }
            self.list_misses(self.defer_commit)?;
            let j = self.jnl.as_mut().ok_or(FsError::Stale)?;
            let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
            let ios = j.intent_group(geo)?;
            self.intent.groups += 1;
            self.queue.extend(ios);
        }
        Ok(())
    }

    /// The data writes of every write epoch before the current one are
    /// done (the embedder counts them, §12.4a): close the write intents
    /// last used then. The next group leaves them out. Not without a commit
    /// since the epoch began: a stale bit set as a write of the previous
    /// one was mapped is told of by the intent until then.
    /// Returns the current epoch (0: no journal).
    pub fn intent_rotate(&mut self) -> u32 {
        let covered = self.intent.covered;
        self.jnl.as_mut().map_or(0, |j| {
            if covered == j.epoch() {
                j.intent_rotate()
            } else {
                j.epoch()
            }
        })
    }

    /// A recovery handle: the files whose range token the failed node held
    /// in XW (from the token server's table, §12.4a).
    pub fn set_recover_files(&mut self, files: alloc::collections::BTreeSet<u64>) {
        self.intent.recover_files = files;
    }

    /// Resolve the write intents the replay found (§12.4a): their inodes
    /// go on the slot's missed-update list for every disk that is down or
    /// being repaired (the repair rewrites every copy there of a listed
    /// inode), and the blocks' copies on up disks are made to agree (the
    /// first fresh copy on an up disk copied over the others). No metadata
    /// changes: a recovery handle holds no token. Runs once per mount or
    /// recovery.
    /// Out of line: the mount steps are inlined into `tess_fs_mount`
    /// (kernel frame limit).
    #[inline(never)]
    fn resolve_intents(&mut self) -> Result<(), FsError> {
        if self.intent.resolved {
            return Ok(());
        }
        let found = self
            .jnl
            .as_ref()
            .map(|j| j.found.clone())
            .unwrap_or_default();
        if found.is_empty() {
            self.intent.resolved = true;
            return Ok(());
        }
        // A disk being repaired missed the writes from before it came back
        // like one still down: the repair finds their files by the lists.
        let missed_by = self.alloc.down_snapshot();
        let down: Vec<u32> = missed_by
            .iter()
            .copied()
            .filter(|d| self.alloc.is_down_not_recovering(*d))
            .collect();
        let copy = self.recover || !self.locks.is_enabled();
        let files = self.intent.recover_files.clone();
        let own = !self.recover;
        let sub = self.geo.as_ref().ok_or(FsError::Stale)?.sub_size();
        let r = self.run(|c| {
            let mut out = Vec::new();
            if !copy {
                return Ok(out);
            }
            for &(ino, first, count) in &found {
                // A file it no longer held: its writes were done first.
                if ino == 0 || (!own && !files.contains(&ino)) {
                    continue;
                }
                match c.inode(ino) {
                    Ok(d) if d.mode & mode::S_IFMT == mode::S_IFREG => {}
                    Err(e @ (FsError::Need | FsError::NeedTok)) => return Err(e),
                    _ => continue,
                }
                for b in first..first.saturating_add(u64::from(count)) {
                    let Some(m) = c.bmap(ino, b, Create::No)? else {
                        continue;
                    };
                    if m.unwritten {
                        continue;
                    }
                    let p = super::fresh_copies(&m.ptr);
                    let mut src = None;
                    let mut dst: Vec<Loc> = Vec::new();
                    for (_, a) in p.replicas() {
                        if down.contains(&a.disk) {
                            // Missed the write: the disk's repair (listed).
                        } else if src.is_none() && !c.alloc.is_recovering(a.disk) {
                            src = Some(c.loc(*a)?);
                        } else {
                            dst.push(c.loc(*a)?);
                        }
                    }
                    if let (Some(from), Some((to, rest))) = (src, dst.split_first()) {
                        let mut alt = Alts::NONE;
                        for (s, l) in alt.0.iter_mut().zip(rest.iter()) {
                            *s = *l;
                        }
                        out.push(IoReq::Copy {
                            from,
                            from_alt: Alts::NONE,
                            to: *to,
                            alt,
                            len: u64::from(m.ptr.nsub) * sub,
                            spare: true,
                        });
                    }
                }
            }
            Ok(out)
        })?;
        if found.iter().any(|f| f.0 == 0) || !copy {
            self.intent.unresolved = true;
        }
        self.intent.found = found.len() as u64;
        self.intent.resyncs = r.len() as u64;
        if !r.is_empty() {
            self.foreign.store(true, Ordering::Release);
        }
        self.queue.extend(r);
        for &(ino, _, _) in &found {
            for d in &missed_by {
                self.miss.pending.insert((*d, ino));
            }
        }
        self.intent.resolved = true;
        Ok(())
    }

    /// A recovery handle: the `(pool, region)` alloc regions the failed node
    /// held in `XW` (frozen until `TokRecovered`, §7.9).
    pub fn set_recover_regions(
        &mut self,
        regions: Option<alloc::collections::BTreeSet<(u16, u32)>>,
    ) {
        self.intent.recover_regions = regions;
    }

    /// Move intents found during cluster recovery whose `AllocRegion` was not
    /// frozen by the failed node and must be reclaimed under normal tokens.
    pub fn take_pending_moves(&mut self) -> Vec<(u64, u64, tess_format::addr::DiskAddr, u16)> {
        core::mem::take(&mut self.intent.pending_moves)
    }

    /// Reclaim unswitched relocation copies deferred from cluster recovery
    /// under normal token locking (§7.9).
    pub fn reclaim_move_intents(
        &mut self,
        moves: &[(u64, u64, tess_format::addr::DiskAddr, u16)],
    ) -> Result<u64, FsError> {
        self.ready()?;
        if moves.is_empty() {
            return Ok(0);
        }
        self.run(|c| {
            let mut freed = 0u64;
            for &(ino, logical, addr, nsub) in moves {
                if !c.chain_bmap_contains(ino, logical, addr)? {
                    c.free_subblocks_idempotent(addr, nsub)?;
                    freed += 1;
                }
            }
            Ok(freed)
        })
    }

    /// Free unswitched relocation copies recorded in `MoveIntent` records of
    /// the replayed journal (§7.9). Out of line for kernel stack frame limits.
    #[inline(never)]
    fn resolve_move_intents(&mut self) -> Result<(), FsError> {
        if self.intent.moves_resolved {
            return Ok(());
        }
        let found = self
            .jnl
            .as_ref()
            .map(|j| j.found_moves.clone())
            .unwrap_or_default();
        if found.is_empty() {
            self.intent.moves_resolved = true;
            return Ok(());
        }
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let mut local = Vec::new();
        let mut deferred = Vec::new();
        for item in found {
            let (_, _, addr, nsub) = item;
            let safe_here = if !self.recover {
                true
            } else if let Some(ref frozen) = self.intent.recover_regions {
                let Ok(d) = geo.disk(addr.disk) else {
                    continue;
                };
                let Ok((blk, _)) = geo.addr_sub(addr, nsub) else {
                    continue;
                };
                let Ok(reg) = geo.block_region(d, blk) else {
                    continue;
                };
                frozen.contains(&(d.pool, reg))
            } else {
                true
            };
            if safe_here {
                local.push(item);
            } else {
                deferred.push(item);
            }
        }
        if !local.is_empty() {
            self.run(|c| {
                for &(ino, logical, addr, nsub) in &local {
                    if !c.chain_bmap_contains(ino, logical, addr)? {
                        c.free_subblocks_idempotent(addr, nsub)?;
                    }
                }
                Ok(())
            })?;
        }
        self.intent.pending_moves = deferred;
        self.intent.moves_resolved = true;
        Ok(())
    }

    /// Write intents: open now, groups written for new ones, and, for a
    /// recovery, intents found and blocks whose copies it made agree.
    /// The last: some could not be resolved (copies may differ until a
    /// scrub).
    pub fn intent_stats(&self) -> (u64, u64, u64, u64, bool) {
        (
            self.jnl.as_ref().map_or(0, |j| j.open_intents() as u64),
            self.intent.groups,
            self.intent.found,
            self.intent.resyncs,
            self.intent.unresolved,
        )
    }

    /// [`Fs::map_whole`] for logical blocks `first..first + n` in one
    /// transaction (writeback of a sequential stream: one map per block
    /// queued every block's writer on the mount lock). Each block's
    /// location and whether it is unwritten.
    pub fn map_whole_range(
        &mut self,
        ino: u64,
        first: u64,
        n: u32,
    ) -> Result<Vec<(Loc, bool)>, FsError> {
        Ok(self
            .map_whole_range_copies(ino, first, n)?
            .into_iter()
            .map(|(l, _, u)| (l, u))
            .collect())
    }

    /// [`Fs::map_whole_range`] with each block's other copies.
    pub fn map_whole_range_copies(
        &mut self,
        ino: u64,
        first: u64,
        n: u32,
    ) -> Result<Vec<(Loc, Alts, bool)>, FsError> {
        self.map_whole_range_as(ino, 0, first, n, true)
    }

    /// [`Fs::map_whole_range_copies`] checking `expected_gen` when non-zero (§10.4).
    pub fn map_whole_range_copies_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        first: u64,
        n: u32,
    ) -> Result<Vec<(Loc, Alts, bool)>, FsError> {
        self.map_whole_range_as(ino, expected_gen, first, n, true)
    }

    /// [`Fs::map_whole_range_copies`] for the writes of another node (the
    /// file's metanode maps for a writer that shipped it, §9.9): the
    /// writer, not this node, journals the intents of the blocks with
    /// copies it overwrites in place ([`Fs::note_write_intents`]), since
    /// only its own journal is closed after its writes.
    pub fn map_whole_range_for_other(
        &mut self,
        ino: u64,
        first: u64,
        n: u32,
    ) -> Result<Vec<(Loc, Alts, bool)>, FsError> {
        self.map_whole_range_as(ino, 0, first, n, false)
    }

    /// [`Fs::map_whole_range_for_other`] checking `expected_gen` when non-zero (§10.4).
    pub fn map_whole_range_for_other_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        first: u64,
        n: u32,
    ) -> Result<Vec<(Loc, Alts, bool)>, FsError> {
        self.map_whole_range_as(ino, expected_gen, first, n, false)
    }

    /// Journal this node's write intents for `blocks` of `ino` (blocks
    /// mapped for it by the file's metanode, [`Fs::map_whole_range_for_other`])
    /// before their writes go out.
    pub fn note_write_intents(&mut self, ino: u64, blocks: &[u64]) -> Result<(), FsError> {
        self.ready()?;
        if blocks.is_empty() {
            return Ok(());
        }
        self.note_intents(ino, blocks.iter().copied())
    }

    /// Exclusive range map of `first..first + n` whole blocks with an optional
    /// trailing tail subblock (`tail_bytes > 0` for `first + n - 1`, §11.4).
    #[allow(clippy::type_complexity)]
    pub fn map_range_tail_copies_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        first: u64,
        n: u32,
        tail_bytes: u32,
    ) -> Result<Vec<(Loc, Alts, u32, bool)>, FsError> {
        self.map_range_tail_as(ino, expected_gen, first, n, tail_bytes, true)
    }

    fn map_whole_range_as(
        &mut self,
        ino: u64,
        expected_gen: u32,
        first: u64,
        n: u32,
        intents: bool,
    ) -> Result<Vec<(Loc, Alts, bool)>, FsError> {
        Ok(self
            .map_range_tail_as(ino, expected_gen, first, n, 0, intents)?
            .into_iter()
            .map(|(l, a, _, u)| (l, a, u))
            .collect())
    }

    #[allow(clippy::type_complexity)]
    fn map_range_tail_as(
        &mut self,
        ino: u64,
        expected_gen: u32,
        first: u64,
        n: u32,
        tail_bytes: u32,
        intents: bool,
    ) -> Result<Vec<(Loc, Alts, u32, bool)>, FsError> {
        self.ready()?;
        // A full range is one of many of a large file's writeback: the
        // producer that fills the journal. A shorter one is a small file,
        // or a file's tail, and waits no sooner than anything else.
        self.bulk = n >= BULK_MAP_BLOCKS;
        let last = first.saturating_add(u64::from(n.saturating_sub(1)));
        // Blocks with copies overwritten in place need their intent.
        let mut over = Vec::new();
        let out = self.run(|c| {
            let d = c.inode_gen(ino, expected_gen)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            let bs = c.geo.data_block_size() as u32;
            let sub = c.geo.sub_size() as u32;
            let mut out = Vec::new();
            for b in first..first.saturating_add(u64::from(n)) {
                let m = if tail_bytes > 0 && b == last {
                    c.bmap_bytes(ino, b, Create::Whole, tail_bytes)?
                        .ok_or(FsError::Io)?
                } else {
                    c.bmap(ino, b, Create::Whole)?.ok_or(FsError::Io)?
                };
                let (l, a) = c.locs(&m.ptr)?;
                if intents && !m.unwritten && has_copies(&m) {
                    over.push(b);
                }
                let bytes = if tail_bytes > 0 && b == last {
                    u32::from(m.ptr.nsub) * sub
                } else {
                    bs
                };
                out.push((l, a, bytes, m.unwritten));
            }
            // The writer's intents tell of the copies it writes. Those it
            // is not told of are stale by this node's word alone: that is
            // durable before the writer hears of the others.
            let x = c.tx.x();
            if !intents && x.marked_stale {
                x.commit_first = true;
            }
            Ok(out)
        });
        self.bulk = false;
        let out = out?;
        if !over.is_empty() {
            self.note_intents(ino, over.into_iter())?;
        }
        Ok(out)
    }

    /// [`Fs::written`] for logical blocks `first..first + n`, one
    /// transaction.
    pub fn written_range(&mut self, ino: u64, first: u64, n: u32) -> Result<(), FsError> {
        self.written_range_gen(ino, 0, first, n)
    }

    /// [`Fs::written_range`] checking `expected_gen` when non-zero (§10.4).
    pub fn written_range_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        first: u64,
        n: u32,
    ) -> Result<(), FsError> {
        self.ready()?;
        self.run(|c| {
            c.inode_gen(ino, expected_gen)?;
            for b in first..first.saturating_add(u64::from(n)) {
                if let Some(m) = c.bmap(ino, b, Create::No)?
                    && m.unwritten
                {
                    c.bmap(ino, b, Create::Meta)?;
                }
            }
            Ok(())
        })
    }

    /// The write of a whole block mapped by [`Fs::map_whole`] is done:
    /// readers see it from now on. Nothing for a block that is no longer
    /// unwritten or no longer there (truncated meanwhile).
    pub fn written(&mut self, ino: u64, logical: u64) -> Result<(), FsError> {
        self.written_gen(ino, 0, logical)
    }

    /// [`Fs::written`] checking `expected_gen` when non-zero (§10.4).
    pub fn written_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        logical: u64,
    ) -> Result<(), FsError> {
        self.ready()?;
        self.run(|c| {
            c.inode_gen(ino, expected_gen)?;
            match c.bmap(ino, logical, Create::No)? {
                // Clears the flag without zeroing.
                Some(m) if m.unwritten => {
                    c.bmap(ino, logical, Create::Meta)?;
                }
                _ => {}
            }
            Ok(())
        })
    }

    /// [`Fs::written`] that also records the block's CRC32C in `BlockPtr.birth`
    /// when `INCOMPAT_DATA_CSUM` is enabled on this file system (§7.6).
    pub fn written_csum(&mut self, ino: u64, logical: u64, csum: u32) -> Result<(), FsError> {
        self.written_csum_gen(ino, 0, logical, csum)
    }

    /// [`Fs::written_csum`] checking `expected_gen` when non-zero (§10.4).
    pub fn written_csum_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        logical: u64,
        csum: u32,
    ) -> Result<(), FsError> {
        self.ready()?;
        let store = self.has_data_csum();
        self.run(|c| {
            c.inode_gen(ino, expected_gen)?;
            if let Some(m) = c.bmap(ino, logical, Create::No)?
                && m.unwritten
            {
                c.bmap(ino, logical, Create::Meta)?;
                if store {
                    c.remap(ino, logical, |p| {
                        let mut n = *p;
                        n.set_data_csum(csum);
                        Ok(n)
                    })?;
                }
            }
            Ok(())
        })
    }

    /// [`Fs::written_range`] that also records per-block CRC32Cs when
    /// `INCOMPAT_DATA_CSUM` is enabled (§7.6).
    pub fn written_range_csum(
        &mut self,
        ino: u64,
        first: u64,
        csums: &[u32],
    ) -> Result<(), FsError> {
        self.written_range_csum_gen(ino, 0, first, csums)
    }

    /// [`Fs::written_range_csum`] checking `expected_gen` when non-zero (§10.4).
    pub fn written_range_csum_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        first: u64,
        csums: &[u32],
    ) -> Result<(), FsError> {
        self.ready()?;
        let store = self.has_data_csum();
        self.run(|c| {
            c.inode_gen(ino, expected_gen)?;
            let d_sub = c.geo.data_block_sys_subs();
            for (i, &csum) in csums.iter().enumerate() {
                let b = first.saturating_add(i as u64);
                if let Some(m) = c.bmap(ino, b, Create::No)?
                    && m.unwritten
                {
                    c.bmap(ino, b, Create::Meta)?;
                    if store && m.ptr.nsub == d_sub {
                        c.remap(ino, b, |p| {
                            let mut n = *p;
                            n.set_data_csum(csum);
                            Ok(n)
                        })?;
                    }
                }
            }
            Ok(())
        })
    }

    /// Clear `ptr_flags::HAS_CSUM` on `first..first + n` of `ino` before an
    /// in-place overwrite (§7.6). Returns whether any pointer changed.
    pub fn clear_data_csum(&mut self, ino: u64, first: u64, n: u32) -> Result<bool, FsError> {
        self.ready()?;
        if !self.has_data_csum() {
            return Ok(false);
        }
        self.run(|c| {
            let mut cleared = false;
            for b in first..first.saturating_add(u64::from(n)) {
                if let Some(m) = c.bmap(ino, b, Create::No)?
                    && m.ptr.flags & tess_format::addr::ptr_flags::HAS_CSUM != 0
                {
                    c.remap(ino, b, |p| {
                        let mut q = *p;
                        q.clear_data_csum();
                        Ok(q)
                    })?;
                    c.tx.x().commit_first = true;
                    cleared = true;
                }
            }
            Ok(cleared)
        })
    }

    /// Return the stored data block CRC32C of `(ino, logical)`, if `HAS_CSUM`
    /// is set (§7.6).
    pub fn data_block_csum(&mut self, ino: u64, logical: u64) -> Result<Option<u32>, FsError> {
        self.ready()?;
        if !self.has_data_csum() {
            return Ok(None);
        }
        self.run(|c| {
            Ok(c.bmap(ino, logical, Create::No)?
                .and_then(|m| m.ptr.data_csum()))
        })
    }

    /// Preallocate logical blocks `first..first + count` of a regular file
    /// (`fallocate`): holes get blocks flagged unwritten (read as zeroes,
    /// zeroed on their first write). The file size is the
    /// embedder's (it publishes it through [`Fs::setattr`]).
    pub fn alloc_range(&mut self, ino: u64, first: u64, count: u64) -> Result<(), FsError> {
        self.ready()?;
        self.run(|c| {
            let d = c.inode(ino)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            for b in first..first.saturating_add(count) {
                c.bmap(ino, b, Create::Unwritten)?;
            }
            Ok(())
        })
    }

    /// Start a collapse (`collapse`) or insert of `n` blocks at logical
    /// block `first` of regular file `ino` (§10.5): records it in the
    /// inode and flags the inode in its map, so that a crash leaves it to
    /// be finished by [`Fs::shift_step`] at the next mount. Data must be
    /// written back first.
    pub fn shift_begin(
        &mut self,
        ino: u64,
        collapse: bool,
        first: u64,
        n: u64,
    ) -> Result<(), FsError> {
        use tess_format::inode::shift_op;
        self.ready()?;
        self.run(|c| {
            let mut d = c.inode(ino)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG
                || n == 0
                || d.flags & inode::iflags::INLINE_DATA != 0
            {
                return Err(FsError::Inval);
            }
            if d.shift.op != shift_op::NONE {
                return Err(FsError::Busy);
            }
            let bs = c.geo.data_block_size();
            let end = first.checked_add(n).ok_or(FsError::Inval)?;
            // As the kernel: a collapse ends before EOF, an insert starts
            // before it.
            let past = if collapse { end } else { first };
            if past.checked_mul(bs).is_none_or(|b| b >= d.size) {
                return Err(FsError::Inval);
            }
            // An insert moves every block from `first` by `n`: one past
            // what the block map addresses (preallocated past EOF) would
            // fail half way.
            if !collapse {
                let lo = c.max_blocks(&d).checked_sub(n).ok_or(FsError::TooBig)?;
                if c.next_mapped(ino, lo.max(first))?.is_some() {
                    return Err(FsError::TooBig);
                }
            }
            d.shift = tess_format::inode::Shift {
                op: if collapse {
                    shift_op::COLLAPSE_FREE
                } else {
                    shift_op::INSERT
                },
                first,
                n,
                bound: if collapse { first } else { u64::MAX },
            };
            c.put_inode(ino, &d)?;
            c.sync_ino_flag(ino)
        })
    }

    /// Atomically move up to `count` whole-block aligned private `BlockPtr`s
    /// from `src_ino` (`src_first..`) into holes of `dst_ino` (`dst_first..`)
    /// without copying data blocks (§18a.4, zero-copy multipart assembly).
    ///
    /// Stops at the first block that is shared with a snapshot, not a full
    /// data block, unwritten, or already mapped in `dst_ino`, and returns the
    /// number of blocks donated in this bounded transaction (at most 256 per
    /// call; caller loops while `donated > 0` and falls back to copy for any
    /// remaining unaligned or snapshot-shared bytes).
    #[inline(never)]
    pub fn donate_blocks(
        &mut self,
        dst_ino: u64,
        dst_first: u64,
        src_ino: u64,
        src_first: u64,
        count: u64,
        now: Ts,
    ) -> Result<u64, FsError> {
        use tess_format::addr::{BIRTH_EPOCH_MASK, BlockPtr};
        self.ready()?;
        if count == 0
            || dst_ino == src_ino
            || dst_ino < sysino::FIRST_USER
            || src_ino < sysino::FIRST_USER
        {
            return Err(FsError::Inval);
        }
        let batch = count.min(256);
        self.run(|c| {
            let (lo, hi) = if src_ino < dst_ino {
                (src_ino, dst_ino)
            } else {
                (dst_ino, src_ino)
            };
            c.need(
                tess_proto::types::TokenKey::InodeObj { ino: lo },
                tess_proto::types::Mode::Xw,
            )?;
            c.need(
                tess_proto::types::TokenKey::InodeObj { ino: hi },
                tess_proto::types::Mode::Xw,
            )?;
            let ds = c.inode(src_ino)?;
            let dd = c.inode(dst_ino)?;
            if ds.mode & mode::S_IFMT != mode::S_IFREG || dd.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            if ds.flags & inode::iflags::INLINE_DATA != 0 {
                return Ok(0);
            }
            let dbs = c.geo.data_block_size();
            let d_sub = c.geo.data_block_sys_subs();
            let max_dst = c.max_blocks(&dd);
            if dst_first.checked_add(batch).is_none_or(|e| e > max_dst) {
                return Err(FsError::TooBig);
            }
            if dd.flags & inode::iflags::INLINE_DATA != 0 {
                c.promote_inline(dst_ino, d_sub)?;
            }
            let mut donated = 0u64;
            for i in 0..batch {
                let sb = src_first.checked_add(i).ok_or(FsError::Inval)?;
                let db = dst_first.checked_add(i).ok_or(FsError::Inval)?;
                if c.bmap(dst_ino, db, Create::No)?.is_some() {
                    break;
                }
                match c.bmap(src_ino, sb, Create::No)? {
                    None => {
                        donated += 1;
                    }
                    Some(m) => {
                        if m.ptr.nsub != d_sub || m.unwritten || c.shared(src_ino, &m.ptr)? {
                            break;
                        }
                        let Some(mut p) = c.remap(src_ino, sb, |_| Ok(BlockPtr::NULL))? else {
                            break;
                        };
                        c.add_nsub_count(src_ino, p.nsub, false)?;
                        p.birth = (p.birth & !BIRTH_EPOCH_MASK) | c.geo.snap_epoch;
                        c.bmap(dst_ino, db, Create::Place(p))?;
                        donated += 1;
                    }
                }
            }
            if donated > 0 {
                let mut ds2 = c.inode(src_ino)?;
                ds2.ctime = super::mono_ctime(ds2.ctime, now);
                ds2.change_count += 1;
                c.put_inode(src_ino, &ds2)?;

                let mut dd2 = c.inode(dst_ino)?;
                let end_bytes = (dst_first + donated).saturating_mul(dbs);
                if end_bytes > dd2.size {
                    dd2.size = end_bytes;
                }
                dd2.mtime = now;
                dd2.ctime = super::mono_ctime(dd2.ctime, now);
                dd2.change_count += 1;
                c.put_inode(dst_ino, &dd2)?;
            }
            Ok(donated)
        })
    }

    /// One step of the shift recorded in `ino` (at most `budget` blocks):
    /// frees the collapsed range, then moves the blocks past it, then sets
    /// the new size and clears the record, each in one transaction with
    /// the record's progress. Returns whether it is done (`Ok(true)` also
    /// when there was nothing to do).
    pub fn shift_step(&mut self, ino: u64, budget: usize) -> Result<bool, FsError> {
        use tess_format::inode::shift_op;
        self.ready()?;
        let bs = self.geo.as_ref().ok_or(FsError::Stale)?.data_block_size();
        self.run(|c| {
            let mut d = c.inode(ino)?;
            let s = d.shift;
            if s.op == shift_op::NONE {
                return Ok(true);
            }
            c.need(
                tess_proto::types::TokenKey::InodeObj { ino },
                tess_proto::types::Mode::Xw,
            )?;
            let end = s.first.saturating_add(s.n);
            match s.op {
                shift_op::COLLAPSE_FREE => {
                    // Freeing is idempotent: no block has moved yet.
                    let mut left = budget as u64;
                    c.free_range_budget(ino, s.first, end, &mut left)?;
                    if c.mapped_logicals(ino, s.first, end)?.is_empty() {
                        d = c.inode(ino)?;
                        d.shift.op = shift_op::COLLAPSE_MOVE;
                        d.shift.bound = end;
                        c.put_inode(ino, &d)?;
                    }
                    Ok(false)
                }
                shift_op::COLLAPSE_MOVE | shift_op::INSERT => {
                    let collapse = s.op == shift_op::COLLAPSE_MOVE;
                    let (lo, hi) = if collapse {
                        (s.bound, u64::MAX)
                    } else {
                        (s.first, s.bound)
                    };
                    let v = c.mapped_logicals(ino, lo, hi)?;
                    let take = v.len().min(budget.max(1));
                    let moved: Vec<u64> = if collapse {
                        v.iter().take(take).copied().collect()
                    } else {
                        v.iter().rev().take(take).copied().collect()
                    };
                    for l in &moved {
                        let to = if collapse {
                            l.checked_sub(s.n)
                        } else {
                            l.checked_add(s.n)
                        }
                        .ok_or(FsError::Inval)?;
                        c.move_block(ino, *l, to)?;
                    }
                    d = c.inode(ino)?;
                    if take < v.len() {
                        if let Some(l) = moved.last() {
                            d.shift.bound = if collapse { l + 1 } else { *l };
                        }
                        c.put_inode(ino, &d)?;
                        return Ok(false);
                    }
                    // Every block moved: the new size, the record gone.
                    d.size = if collapse {
                        d.size.saturating_sub(s.n * bs)
                    } else {
                        d.size.saturating_add(s.n * bs)
                    };
                    d.shift = tess_format::inode::Shift::default();
                    c.put_inode(ino, &d)?;
                    c.sync_ino_flag(ino)?;
                    Ok(true)
                }
                _ => Err(FsError::Corrupt),
            }
        })
    }

    /// Up to `max` files with a shift left unfinished by a crash, from
    /// `from` (§10.5): flagged in the inode maps like orphans.
    pub fn shifts(&mut self, mut from: u64, max: usize) -> Result<Vec<u64>, FsError> {
        let mut out = Vec::new();
        while out.len() < max {
            let (batch, next, done) = self.shifts_step(from, max - out.len())?;
            out.extend(batch);
            if done {
                break;
            }
            from = next;
        }
        Ok(out)
    }

    /// Bounded 16-region window of [`Self::shifts`]: returns `(found, next_ino, done)`.
    pub fn shifts_step(&mut self, from: u64, max: usize) -> Result<(Vec<u64>, u64, bool), FsError> {
        self.ready()?;
        let per = u64::from(tess_format::inomap::INOS_PER_REGION);
        let first_r = u32::try_from(from / per).unwrap_or(u32::MAX);
        let n = self.geo.as_ref().ok_or(FsError::Stale)?.n_ino_regions;
        if first_r >= n || max == 0 {
            return Ok((Vec::new(), u64::from(n) * per, true));
        }
        let end_r = first_r.saturating_add(16).min(n);
        self.run(|c| {
            let mut out = Vec::new();
            for r in first_r..end_r {
                for ino in c.ino_flagged_from(r, from)? {
                    if c.inode(ino)?.shift.op != tess_format::inode::shift_op::NONE {
                        out.push(ino);
                        if out.len() == max {
                            return Ok((out, ino + 1, false));
                        }
                    }
                }
            }
            Ok((out, u64::from(end_r) * per, end_r >= n))
        })
    }

    /// Punch a hole over bytes `off..off + len` of a regular file: whole
    /// blocks in the range are freed, the covered parts of partial blocks
    /// are zeroed on disk. Dirty cached data of the range must have been
    /// written back first.
    pub fn punch(&mut self, ino: u64, off: u64, len: u64) -> Result<(), FsError> {
        self.punch_gen(ino, 0, off, len)
    }

    /// [`Fs::punch`] checking `expected_gen` when non-zero (§10.4).
    pub fn punch_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        off: u64,
        len: u64,
    ) -> Result<(), FsError> {
        self.ready()?;
        self.freeing(|f| f.punch_in(ino, expected_gen, off, len))
    }

    fn punch_in(&mut self, ino: u64, expected_gen: u32, off: u64, len: u64) -> Result<(), FsError> {
        let end = off.checked_add(len).ok_or(FsError::Inval)?;
        self.run(|c| {
            let d = c.inode_gen(ino, expected_gen)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            if d.flags & inode::iflags::INLINE_DATA != 0 {
                let cap = inode::inline_capacity(c.geo.inode_size, d.xattr_len) as u64;
                let lo = off.min(d.size).min(cap) as usize;
                let hi = end.min(d.size).min(cap) as usize;
                if lo < hi {
                    let mut d2 = d;
                    d2.change_count += 1;
                    c.put_inode(ino, &d2)?;
                    let rec = c.rec_mut(ino)?;
                    let tail = inode::tail_mut(rec)?;
                    tail.get_mut(lo..hi).ok_or(FsError::Corrupt)?.fill(0);
                    inode::reseal_record(rec)?;
                }
                return Ok(());
            }
            let bs = c.geo.data_block_size();
            c.free_range(ino, off.div_ceil(bs), end / bs)?;
            // Partial blocks at either end (one block if both are in it).
            let mut zero = |b: u64, from: u64, to: u64| -> Result<(), FsError> {
                if from >= to {
                    return Ok(());
                }
                c.cow_path(ino, b, true)?;
                if let Some(m) = c.bmap(ino, b, Create::No)?
                    && !m.unwritten
                {
                    let ptr_bytes = u64::from(m.ptr.nsub) * c.geo.sub_size();
                    let clamped_to = to.min(ptr_bytes);
                    if from < clamped_to {
                        let had_csum = m.ptr.flags & tess_format::addr::ptr_flags::HAS_CSUM != 0;
                        let p = c.write_ptr(ino, b, &m.ptr)?;
                        let (loc, alt) = c.locs(&p)?;
                        let l = Loc::new(loc.disk, loc.off + from);
                        if had_csum {
                            c.tx.x()
                                .post_zero
                                .push((l, alt.shifted(from), clamped_to - from));
                        } else {
                            c.tx.zero.push((l, alt.shifted(from), clamped_to - from));
                        }
                        c.tx.x().owners.push((l, ino, b));
                    }
                }
                Ok(())
            };
            let (hb, tb) = (off / bs, end / bs);
            let (head, tail) = (!off.is_multiple_of(bs), !end.is_multiple_of(bs));
            if head {
                let to = if hb == tb { end % bs } else { bs };
                zero(hb, off % bs, to)?;
            }
            if tail && (tb != hb || !head) {
                zero(tb, 0, end % bs)?;
            }
            Ok(())
        })
    }

    /// Free at most `budget` blocks of a regular file at or past logical
    /// block `from` (and the indirect blocks left empty). Returns whether
    /// none are left. Truncating or freeing a big file in several such
    /// steps keeps each transaction bounded.
    pub fn trim(&mut self, ino: u64, from: u64, budget: u64) -> Result<bool, FsError> {
        self.trim_gen(ino, 0, from, budget)
    }

    /// [`Fs::trim`] checking `expected_gen` when non-zero (§10.4).
    pub fn trim_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        from: u64,
        budget: u64,
    ) -> Result<bool, FsError> {
        self.ready()?;
        self.run(|c| {
            let d = c.inode_gen(ino, expected_gen)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG || d.flags & inode::iflags::INLINE_DATA != 0 {
                return Ok(true);
            }
            let mut left = budget;
            c.free_range_budget(ino, from, u64::MAX, &mut left)?;
            Ok(left > 0)
        })
    }

    /// Concurrent [`Fs::trim_gen`] running on `&self` with caller-local `op` (§10.4, §11.2).
    pub fn trim_concurrent_gen(
        &self,
        op: &mut OpCtx,
        ino: u64,
        expected_gen: u32,
        from: u64,
        budget: u64,
    ) -> Result<bool, FsError> {
        self.ready()?;
        self.run_concurrent(op, true, false, |c| {
            let d = c.inode_gen(ino, expected_gen)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG || d.flags & inode::iflags::INLINE_DATA != 0 {
                return Ok(true);
            }
            let mut left = budget;
            c.free_range_budget(ino, from, u64::MAX, &mut left)?;
            Ok(left > 0)
        })
    }

    /// `SEEK_DATA` (`data`) or `SEEK_HOLE` from logical block `from`: the
    /// first block at or after it that is mapped, or a hole. `None` for
    /// data past the last mapped block (holes never run out: the caller
    /// bounds them by the file size).
    pub fn seek_block(&mut self, ino: u64, from: u64, data: bool) -> Result<Option<u64>, FsError> {
        self.ready()?;
        self.run(|c| Self::seek_block_inner(c, ino, from, data))
    }

    /// Concurrent [`Fs::seek_block`] running on `&self` with caller-local `op`.
    pub fn seek_block_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        from: u64,
        data: bool,
    ) -> Result<Option<u64>, FsError> {
        self.ready()?;
        self.run_concurrent(op, false, false, |c| {
            Self::seek_block_inner(c, ino, from, data)
        })
    }

    fn seek_block_inner(
        c: &mut Ctx<'_, L>,
        ino: u64,
        from: u64,
        data: bool,
    ) -> Result<Option<u64>, FsError> {
        let d = c.inode(ino)?;
        if d.flags & inode::iflags::INLINE_DATA != 0 && d.mode & mode::S_IFMT == mode::S_IFREG {
            return if data {
                Ok((from == 0 && d.size > 0).then_some(0))
            } else {
                Ok(Some(if from == 0 && d.size > 0 { 1 } else { from }))
            };
        }
        if data {
            return Ok(c.next_mapped(ino, from)?.map(|(b, ..)| b));
        }
        let mut b = from;
        loop {
            match c.next_mapped(ino, b)? {
                Some((m, ..)) if m == b => b += 1,
                _ => return Ok(Some(b)),
            }
        }
    }

    /// Mapped extents of a regular file from logical block `from`, merged
    /// where whole blocks are contiguous on disk and equally (un)written:
    /// `(logical, loc, blocks, unwritten)`, at most `max` of them.
    pub fn extents(
        &mut self,
        ino: u64,
        from: u64,
        max: usize,
    ) -> Result<Vec<(u64, Loc, u64, bool)>, FsError> {
        self.ready()?;
        self.run(|c| {
            let bs = c.geo.data_block_size();
            let d_sub = c.geo.data_block_sys_subs();
            let mut out: Vec<(u64, Loc, u64, bool)> = Vec::new();
            let mut b = from;
            let mut prev_full = false;
            while let Some((l, p)) = c.next_mapped_ptr(ino, b)? {
                let uw = p.flags & tess_format::addr::ptr_flags::UNWRITTEN != 0;
                let loc = c.loc(p.addr[0])?;
                let full = p.nsub == d_sub;
                let n = out.len();
                match out.last_mut() {
                    Some(e)
                        if prev_full
                            && full
                            && e.0 + e.2 == l
                            && e.3 == uw
                            && e.1.disk == loc.disk
                            && e.1.off + e.2 * bs == loc.off =>
                    {
                        e.2 += 1;
                    }
                    _ if n == max => break,
                    _ => out.push((l, loc, 1, uw)),
                }
                prev_full = full;
                b = l + 1;
            }
            Ok(out)
        })
    }

    /// Mapped byte-granular extents of a regular file from logical block `from`
    /// (`fiemap`, §7.5, §10.2): `(logical_block, loc, byte_len, unwritten, inline)`.
    pub fn extents_bytes(
        &mut self,
        ino: u64,
        from: u64,
        max: usize,
    ) -> Result<Vec<ByteExtent>, FsError> {
        self.ready()?;
        if max == 0 {
            return Ok(Vec::new());
        }
        self.run(|c| Self::extents_bytes_inner(c, ino, from, max))
    }

    /// Concurrent [`Fs::extents_bytes`] running on `&self` with caller-local `op`.
    pub fn extents_bytes_concurrent(
        &self,
        op: &mut OpCtx,
        ino: u64,
        from: u64,
        max: usize,
    ) -> Result<Vec<ByteExtent>, FsError> {
        self.ready()?;
        if max == 0 {
            return Ok(Vec::new());
        }
        self.run_concurrent(op, false, false, |c| {
            Self::extents_bytes_inner(c, ino, from, max)
        })
    }

    fn extents_bytes_inner(
        c: &mut Ctx<'_, L>,
        ino: u64,
        from: u64,
        max: usize,
    ) -> Result<Vec<ByteExtent>, FsError> {
        let d = c.inode(ino)?;
        if d.flags & inode::iflags::INLINE_DATA != 0 && d.mode & mode::S_IFMT == mode::S_IFREG {
            if from == 0 && d.size > 0 {
                return Ok(alloc::vec![(0, Loc::new(0, 0), d.size, false, true)]);
            }
            return Ok(Vec::new());
        }
        let bs = c.geo.data_block_size();
        let sub = c.geo.sub_size();
        let mut out: Vec<(u64, Loc, u64, bool, bool)> = Vec::new();
        let mut b = from;
        while let Some((l, p)) = c.next_mapped_ptr(ino, b)? {
            let uw = p.flags & tess_format::addr::ptr_flags::UNWRITTEN != 0;
            let loc = c.loc(p.addr[0])?;
            let len = u64::from(p.nsub) * sub;
            let n = out.len();
            match out.last_mut() {
                Some(e)
                    if e.2.is_multiple_of(bs)
                        && len == bs
                        && e.0 + (e.2 / bs) == l
                        && e.3 == uw
                        && e.1.disk == loc.disk
                        && e.1.off + e.2 == loc.off =>
                {
                    e.2 += bs;
                }
                _ if n == max => break,
                _ => out.push((l, loc, len, uw, false)),
            }
            b = l + 1;
        }
        Ok(out)
    }

    pub fn readdir(
        &mut self,
        dir: u64,
        pos: u64,
        max: usize,
    ) -> Result<(Vec<DirEntryOut>, bool), FsError> {
        self.ready()?;
        self.active_ro_dir.store(dir, Ordering::Relaxed);
        self.run(|c| c.dir_read(dir, pos, max))
    }

    /// Parent directory of `dir` (for `..`).
    pub fn parent(&mut self, dir: u64) -> Result<u64, FsError> {
        self.ready()?;
        self.run(|c| Ok(c.dir_inode(dir)?.parent_hint))
    }

    pub fn statfs(&self) -> Result<StatFs, FsError> {
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        // The cluster-wide count of the allocation manager (§10.7), else
        // this node's. Blocks freed but not committed yet are free at the
        // next commit (an allocation that needs them commits first).
        let free = self
            .alloc
            .with_mgr(|m| m.free_blocks())
            .unwrap_or(self.alloc.free_blocks() + self.alloc.n_quarantined());
        let reserve = geo.pool0_meta_reserve().max(super::alloc::RESERVE_BLOCKS);
        Ok(StatFs {
            block_size: geo.block_size() as u64,
            blocks: geo
                .disks
                .iter()
                .filter(|d| d.status != tess_format::desc::DiskStatus::Removed)
                .map(|d| d.n_blocks)
                .sum(),
            free_blocks: free,
            avail_blocks: avail_blocks(free, geo.block_size(), reserve),
            files: geo.max_ino(),
            free_files: geo
                .max_ino()
                .saturating_sub(self.alloc.with_mgr(|m| m.used_inodes())),
        })
    }

    // ---- durability -----------------------------------------------------

    /// Whether dirty metadata should be committed before more changes.
    pub fn needs_sync(&self) -> bool {
        let Some(j) = self.jnl.as_ref() else {
            return false;
        };
        self.cache.dirty_bytes() as u64 * 2 > j.bytes()
    }

    /// [`Fs::needs_sync`] for the mapping of data blocks to write, with
    /// deferred commits: at half that threshold. Writeback
    /// of a large file dirties block maps and allocation maps for as long
    /// as it runs, a commit's I/O for as long as its data flush takes
    /// (tens of seconds on a slow disk after 10 GiB): writeback then used
    /// up the whole threshold, and a create or mkdir waited for the
    /// commit behind it (12 s). The other half is theirs: writeback,
    /// which made the wait, takes it (its blocks already mapped go on
    /// being written meanwhile).
    pub fn bulk_needs_sync(&self) -> bool {
        let Some(j) = self.jnl.as_ref() else {
            return false;
        };
        self.cache.dirty_bytes() as u64 * 4 > j.bytes()
    }

    /// Dirty metadata is half way to [`Fs::needs_sync`] and no commit
    /// runs: the embedder starts one whose I/O runs without the mount
    /// lock ([`Fs::sync_begin`]), so that the operations seldom reach the
    /// threshold where they commit themselves, their I/O under the lock.
    pub fn commit_due(&self) -> bool {
        let Some(j) = self.jnl.as_ref() else {
            return false;
        };
        self.commit_open.is_none()
            && !self.failed
            && !self.is_read_only()
            && (self.cache.dirty_bytes() as u64 * 4 > j.bytes()
                || self.alloc.n_quarantined() >= 4096
                || !self.missed.is_empty())
    }

    pub fn is_dirty(&self) -> bool {
        self.cache.dirty_bytes() > 0 || !self.cache.qpending.is_empty() || !self.missed.is_empty()
    }

    /// Commit all dirty metadata through the journal and write it home.
    pub fn sync(&mut self) -> Result<(), FsError> {
        self.sync_inner(true)
    }

    /// Commit all dirty metadata for a token revoke: skips `mark_missed`
    /// so the revoke path never acquires unrelated metadata tokens over
    /// the network while holding the revoking token (§9.3).
    pub fn sync_revoke(&mut self) -> Result<(), FsError> {
        self.sync_inner(false)
    }

    fn sync_inner(&mut self, mark_missed: bool) -> Result<(), FsError> {
        let built = self.commit_build(false, mark_missed)?;
        self.intent.covered = self.epoch();
        if let Some((ios, prune_tail)) = built {
            self.queue.extend(ios);
            self.miss.unsaved = false;
            self.cache.mark_all_clean();
            if let Some(t) = prune_tail {
                self.replay_keys.retain(|_, lsn| *lsn >= t);
            }
            let freed = self.alloc.release_quarantine();
            self.forget_freed(freed);
        }
        Ok(())
    }

    /// [`Fs::sync`] with the commit's I/O handed to the embedder, which
    /// runs it without the mount lock (operations go on meanwhile, §9.5)
    /// and then calls [`Fs::sync_end`]. A `full` group (the periodic
    /// commit) flushes every disk first and logs the retirements, else
    /// it may be lazy (an fsync's, §8.6). Until then
    /// the committed units stay cached (no read can find their old home
    /// contents), the blocks the commit frees stay unallocated, and
    /// whatever else writes the journal (a commit, a checkpoint, a write
    /// intent group) fails [`FsError::NeedCommit`]. `None`: nothing to
    /// commit.
    pub fn sync_begin(&mut self, full: bool) -> Result<Option<CommitIo>, FsError> {
        self.sync_begin_inner(full, true)
    }

    /// [`Fs::sync_begin`] for a token revoke: skips `mark_missed` so the
    /// revoke handler never acquires unrelated metadata tokens while
    /// holding the revoking token (§9.3).
    pub fn sync_begin_revoke(&mut self) -> Result<Option<CommitIo>, FsError> {
        self.sync_begin_inner(false, false)
    }

    /// The current write epoch (0: no journal).
    fn epoch(&self) -> u32 {
        self.jnl.as_ref().map_or(0, Journal::epoch)
    }

    fn sync_begin_inner(
        &mut self,
        full: bool,
        mark_missed: bool,
    ) -> Result<Option<CommitIo>, FsError> {
        let lsn = self.jnl.as_ref().map_or(0, Journal::next_seq);
        let prev_from = self.jnl.as_ref().and_then(Journal::replay_from);
        let built = self.commit_build(full, mark_missed)?;
        self.intent.built = self.epoch();
        let Some((ios, prune_tail)) = built else {
            self.intent.covered = self.intent.built;
            return Ok(None);
        };
        // The pieces it logs are home only after its I/O (§8.6).
        if let Some(j) = self.jnl.as_mut() {
            j.hold(lsn);
        }
        let id = self.commit_next;
        self.commit_next += 1;
        self.commit_open = Some(id);
        self.commit_prune_tail = prune_tail;
        self.commit_prev_from = Some(prev_from);
        self.cache.mark_all_clean_pinned();
        self.alloc.quarantine_committing();
        Ok(Some(CommitIo {
            id,
            ios: ios.into(),
        }))
    }

    /// [`Fs::checkpoint`] with its I/O handed to the embedder so checkpoint
    /// disk writes and flushes run without the mount lock (§9.5), finished by
    /// [`Fs::sync_end`]. Returns `None` if the journal is already checkpointed.
    pub fn checkpoint_begin(&mut self) -> Result<Option<CommitIo>, FsError> {
        self.no_open_commit()?;
        if self.failed {
            return Err(FsError::Io);
        }
        if self.cache.dirty_bytes() > 0 {
            self.why = "checkpoint with uncommitted metadata";
            return Err(FsError::Inval);
        }
        self.list_misses(true)?;
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let j = self.jnl.as_mut().ok_or(FsError::Stale)?;
        let ios = j.checkpoint(geo)?;
        if ios.is_empty() {
            self.replay_keys.clear();
            self.replay_untagged = None;
            return Ok(None);
        }
        let id = self.commit_next;
        self.commit_next += 1;
        self.commit_open = Some(id);
        self.commit_prune_tail = Some(u64::MAX);
        self.commit_prev_from = None;
        Ok(Some(CommitIo {
            id,
            ios: ios.into(),
        }))
    }

    /// The I/O of commit `c` ([`Fs::sync_begin`] or [`Fs::checkpoint_begin`])
    /// is done: durable when `ok`, else failed (an I/O error: no further
    /// changes, as after a failed [`Fs::sync`]).
    pub fn sync_end(&mut self, c: &CommitIo, ok: bool) {
        if self.commit_open != Some(c.id) {
            return;
        }
        self.commit_open = None;
        let prune_tail = self.commit_prune_tail.take();
        self.commit_prev_from = None;
        self.cache.unpin();
        if ok {
            if let Some(t) = prune_tail {
                if t == u64::MAX {
                    self.replay_keys.clear();
                    self.replay_untagged = None;
                } else {
                    self.replay_keys.retain(|_, lsn| *lsn >= t);
                }
            }
            if let Some(j) = self.jnl.as_mut() {
                j.release();
            }
            self.miss.unsaved = false;
            self.intent.covered = self.intent.built;
            let freed = self.alloc.release_committing();
            self.forget_freed(freed);
        } else {
            self.failed = true;
        }
    }

    /// Log `data`, bytes of file `ino` at `pos` inside one block (whole
    /// subblocks), in the next commit group instead of writing it home now
    /// (the write cache, GPFS's highly available write cache, §8.6): the
    /// write is durable once that group is ([`Fs::sync`]), and the
    /// embedder writes it home after, then calls [`Fs::data_retired`]
    /// with the id returned. `None`: not logged, write it the usual way
    /// (an unwritten block, a block shared with a snapshot, or logged data
    /// already holding a quarter of the journal). Holes allocate a fresh
    /// block (`new_block` true: the home write zeroes the rest of the block).
    /// Returns [`LoggedPiece`] when logged, or `None` to write home as usual.
    pub fn log_data(
        &mut self,
        ino: u64,
        pos: u64,
        data: &[u8],
    ) -> Result<Option<LoggedPiece>, FsError> {
        self.log_data_gen(ino, 0, pos, data)
    }

    /// [`Fs::log_data`] checking `expected_gen` when non-zero (§10.4).
    pub fn log_data_gen(
        &mut self,
        ino: u64,
        expected_gen: u32,
        pos: u64,
        data: &[u8],
    ) -> Result<Option<LoggedPiece>, FsError> {
        self.ready()?;
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let (bs, sys_bs, sub) = (
            geo.data_block_size(),
            geo.block_size() as u64,
            geo.sub_size(),
        );
        let (logical, off, len) = (pos / bs, pos % bs, data.len() as u64);
        if len == 0 || off + len > bs || !off.is_multiple_of(sub) || !len.is_multiple_of(sub) {
            return Err(FsError::Inval);
        }
        let j = self.jnl.as_ref().ok_or(FsError::Stale)?;
        if j.data_bytes() as u64 + len > j.bytes() / 4 || j.has_new_block(ino, logical) {
            return Ok(None);
        }
        let mut copies = false;
        let mapped = self.run(|c| {
            let d = c.inode_gen(ino, expected_gen)?;
            if d.mode & mode::S_IFMT != mode::S_IFREG {
                return Err(FsError::Inval);
            }
            if d.flags & inode::iflags::INLINE_DATA != 0 {
                if logical != 0
                    || off != 0
                    || len > sys_bs
                    || d.size > len
                    || (!c.has_subblocks && bs != sys_bs)
                {
                    return Ok(None);
                }
                if let Some((_, saved_size)) = c.clear_inline_file(ino)? {
                    let mut d2 = c.inode(ino)?;
                    d2.size = saved_size;
                    c.put_inode(ino, &d2)?;
                }
            }
            let s_sub = c.geo.subs_per_block();
            match c.bmap(ino, logical, Create::No)? {
                Some(m) => {
                    if m.unwritten
                        || c.shared(ino, &m.ptr)?
                        || off + len > u64::from(m.ptr.nsub) * sub
                    {
                        Ok(None)
                    } else {
                        let m = c
                            .bmap_bytes(ino, logical, Create::Data, (off + len) as u32)?
                            .ok_or(FsError::Io)?;
                        copies = has_copies(&m);
                        let (l, a) = c.locs(&m.ptr)?;
                        Ok(Some((l, a, false, false)))
                    }
                }
                None if !c.has_subblocks => {
                    if bs != sys_bs {
                        return Ok(None);
                    }
                    let m = c.bmap(ino, logical, Create::Piece)?.ok_or(FsError::Io)?;
                    let (l, a) = c.locs(&m.ptr)?;
                    Ok(Some((l, a, true, true)))
                }
                None => {
                    let d_cur = c.inode(ino)?;
                    let is_tail = d_cur.size <= (logical + 1).saturating_mul(bs)
                        && c.next_mapped(ino, logical + 1)?.is_none();
                    if is_tail
                        && off == 0
                        && len <= sys_bs
                        && d_cur.size <= logical.saturating_mul(bs) + len
                    {
                        let m = c
                            .bmap_bytes(ino, logical, Create::Piece, len as u32)?
                            .ok_or(FsError::Io)?;
                        if u64::from(m.ptr.nsub) * sub != len {
                            return Err(FsError::Corrupt);
                        }
                        let (l, a) = c.locs(&m.ptr)?;
                        Ok(Some((l, a, true, false)))
                    } else if !is_tail && bs == sys_bs {
                        let m = c.bmap(ino, logical, Create::Piece)?.ok_or(FsError::Io)?;
                        if u32::from(m.ptr.nsub) != s_sub {
                            return Err(FsError::Corrupt);
                        }
                        let (l, a) = c.locs(&m.ptr)?;
                        Ok(Some((l, a, true, true)))
                    } else {
                        Ok(None)
                    }
                }
            }
        })?;
        let Some((loc, alt, new_block, zero_rest)) = mapped else {
            return Ok(None);
        };
        if !new_block && copies {
            self.note_intents(ino, core::iter::once(logical))?;
        }
        let (loc, alt) = (Loc::new(loc.disk, loc.off + off), alt.shifted(off));
        let id = self.piece_next;
        self.piece_next += 1;
        let mut buf = Vec::new();
        buf.try_reserve_exact(data.len())
            .map_err(|_| FsError::NoSpace)?;
        buf.extend_from_slice(data);
        self.jnl.as_mut().ok_or(FsError::Stale)?.stage(Piece {
            id,
            loc,
            alt,
            ino,
            logical,
            data: buf,
            new_block,
            zero_rest,
        });
        Ok(Some(LoggedPiece {
            id,
            loc,
            alt,
            new_block,
            zero_rest,
        }))
    }

    /// Pieces the write cache logged are home but their retirement is
    /// not logged yet (§8.6): a replay would write them again. A revoke
    /// of a range token commits first (after its pages' writeback, which
    /// waits for their pieces), so another node's later writes are never
    /// reverted by it.
    pub fn data_in_log(&self) -> bool {
        self.jnl.as_ref().is_some_and(Journal::retired_unlogged)
    }

    /// Whether piece `id` may be written home (§8.6): `Some(true)` its
    /// group is durable, `Some(false)` not yet (staged, or its commit's
    /// I/O runs on), `None` unknown (retired, or lost to a failed mount:
    /// [`Fs::is_failed`]).
    pub fn piece_durable(&self, id: u64) -> Option<bool> {
        self.jnl.as_ref().and_then(|j| j.piece_durable(id))
    }

    /// The piece `id` the write cache logged is written home, on every
    /// copy that is not down (§8.6): its group's pages are free once its
    /// other pieces are home too.
    pub fn data_retired(&mut self, id: u64) {
        if let Some(j) = self.jnl.as_mut() {
            j.retire(id);
        }
    }

    /// A copy of a commit's home writes may miss them (its disk went down
    /// since the commit was built), which is known only once they ran: the
    /// journal then tells of the commit until the miss is listed (§12.4).
    /// Called before a group that lets go of it: what is not listed yet is
    /// committed here, or by the embedder (`defer`).
    #[inline(never)]
    fn list_misses(&mut self, defer: bool) -> Result<(), FsError> {
        if self.miss.pending.is_empty() {
            return Ok(());
        }
        self.miss_flush()?;
        match (self.miss.unsaved, defer) {
            (false, _) => Ok(()),
            (true, true) => Err(FsError::NeedCommit),
            (true, false) => self.sync_inner(false),
        }
    }

    /// `Err(NeedCommit)` while a commit's I/O runs: the journal is the
    /// embedder's until it ends.
    fn no_open_commit(&self) -> Result<(), FsError> {
        match self.commit_open {
            Some(_) => Err(FsError::NeedCommit),
            None => Ok(()),
        }
    }

    /// Freed blocks are reusable: cached units inside them go (a block may
    /// come back with another unit layout).
    fn forget_freed(&mut self, freed: alloc::collections::BTreeSet<(u32, u64)>) {
        let Some(geo) = self.geo.as_ref() else {
            return;
        };
        let bs = geo.block_size() as u64;
        for (disk, block) in freed {
            if let Ok(off) = geo.byte_off(geo.block_addr(disk, block)) {
                self.cache.forget_range(disk, off, bs);
            }
        }
    }

    /// The I/O of a commit of every dirty unit (`None`: nothing dirty);
    /// the caller marks the units clean and releases the quarantine. A
    /// `full` group flushes every disk first and logs the retirements
    /// (the periodic commit), else it may be lazy (§8.6).
    #[allow(clippy::type_complexity)]
    fn commit_build(
        &mut self,
        full: bool,
        mark_missed: bool,
    ) -> Result<Option<(Vec<IoReq>, Option<u64>)>, FsError> {
        self.no_open_commit()?;
        if self.failed {
            return Err(FsError::Io);
        }
        // Copies that missed writes are stale in this commit (§12.7): in
        // it, whatever is dirty already (deferred, it would wait for
        // this very commit). Skipped on revoke commits so revoking one
        // metadata token never acquires unrelated inode/ifile tokens.
        if mark_missed {
            let folding = self.folding;
            self.folding = true;
            let r = self.mark_missed();
            self.folding = folding;
            r?;
        }
        // Quota usage kept aside goes into the ledgers first, in this
        // commit (with the operations that changed it).
        if !self.cache.qpending.is_empty() {
            let folding = core::mem::replace(&mut self.folding, true);
            let r = self.run(|c| c.fold_quota());
            self.folding = folding;
            r?;
            self.cache.qpending.clear();
        }
        // Misses go on this slot's list in this commit (§12.4).
        if self.alloc.has_down() || !self.miss.pending.is_empty() {
            self.miss_commit()?;
        }
        // Retirements alone: logged by a full group (a lazy one would not).
        let staged = self
            .jnl
            .as_ref()
            .is_some_and(|j| j.has_staged() || (j.retired_unlogged() && (full || !self.lazy_home)));
        if self.cache.dirty_bytes() == 0 && !staged {
            return Ok(None);
        }
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let j = self.jnl.as_mut().ok_or(FsError::Stale)?;
        let dirty = self.cache.dirty_bytes() as u64;
        self.cache.seal_dirty();
        let frees = self.alloc.has_quarantined();
        let full = full || self.foreign.load(Ordering::Acquire);
        let tail = j.next_seq();
        let dirty_locs: Vec<Loc> = self.cache.dirty().map(|d| d.loc).collect();
        for loc in dirty_locs {
            match self.cache.key_of(loc) {
                Some(k) => {
                    self.replay_keys.insert(k, tail);
                }
                None => self.replay_untagged = Some(tail),
            }
        }
        let logical_log = self
            .desc
            .as_ref()
            .is_some_and(|d| d.incompat & tess_format::desc::features::INCOMPAT_LOGICAL_LOG != 0);
        j.set_logical_log(logical_log);
        j.set_move_intents_enabled(self.level15_allowed);
        let (ios, lazy) = j.commit_as(geo, self.cache.dirty(), full, frees)?;
        let prune_tail = (!lazy).then_some(tail);
        self.foreign.store(false, Ordering::Release);
        self.commits += 1;
        self.commit_bytes += dirty;
        Ok(Some((ios, prune_tail)))
    }

    /// Check metadata tokens (shared mounts): every operation then needs
    /// the token of each unit it touches and fails with
    /// [`FsError::NeedTok`] until the embedder acquired it (§9.1).
    /// Accept any copy of a mirrored disk at mount (offline tools given
    /// device paths by the admin).
    pub fn set_any_member(&mut self, on: bool) {
        self.any_member = on;
    }

    /// Commits may leave their units' home writes unflushed until the
    /// next full group (with the write cache, §8.6).
    pub fn set_lazy_home(&mut self, on: bool) {
        self.lazy_home = on;
        if let Some(j) = self.jnl.as_mut() {
            j.set_lazy(on);
        }
    }

    /// An operation that would change metadata while [`Fs::needs_sync`]
    /// fails [`FsError::NeedCommit`] instead of committing itself: the
    /// embedder commits with [`Fs::sync_begin`], its I/O without the
    /// mount lock, and runs the operation again. Operations that change
    /// nothing go on meanwhile.
    pub fn set_defer_commit(&mut self, on: bool) {
        self.defer_commit = on;
    }

    pub fn set_locking(&mut self, on: bool) {
        self.locks.set_enabled(on);
    }

    /// The token the last operation stopped on.
    pub fn want_tok(&mut self) -> Option<(TokenKey, Mode)> {
        self.locks.take_want()
    }

    /// Mark metadata token `key` as revoking so operations stop on `NeedTok`
    /// while the embedder drops the mount lock to commit or report counts.
    pub fn tok_revoking(&mut self, key: TokenKey) {
        self.locks.insert_revoking(key);
    }

    /// Whether metadata token `key` is currently marked revoking.
    pub fn is_tok_revoking(&self, key: &TokenKey) -> bool {
        self.locks.contains_revoking(key)
    }

    /// Whether metadata token `key` is currently held in the core lock table.
    pub fn is_tok_held(&self, key: &TokenKey) -> bool {
        self.locks.contains_held(key)
    }

    /// Finish revoking metadata token `key` down to `mode`. Fails with
    /// `Inval` (sync first) as [`Fs::tok_changed`] does, and for the barrier
    /// while a miss is on no list (recorded since the revoke's last commit).
    pub fn tok_end_revoke(&mut self, key: TokenKey, mode: Mode) -> Result<(), FsError> {
        if key == barrier_key() && mode == Mode::Nl {
            if self.miss_unlisted() {
                return Err(FsError::Inval);
            }
            // Listed, as the repairs after the next holder's changes count.
            self.miss.pending.clear();
        }
        self.tok_changed(key, mode)?;
        self.locks.remove_revoking(&key);
        Ok(())
    }

    /// Mode in which this node now holds metadata token `key`. Going to
    /// `Nl` drops the units it covers; downgrading `Xw` to `Ro` or `Nl`
    /// fails with `Inval` while any unit it covers is dirty or pinned
    /// (sync first).
    /// Whether this node holds metadata token `key` in at least `mode`.
    #[inline]
    pub fn locks_covers(&self, key: &TokenKey, mode: Mode) -> bool {
        self.locks.covers(key, mode)
    }

    /// Concurrent non-barrier token grant/pin on `&self` (§11.2).
    /// Must only be called for `key != barrier_key()` and `mode != Mode::Nl`
    /// while holding shared `meta_rwsem` (mutually exclusive with revokes,
    /// reclaims, reloads, and barrier transitions).
    pub fn tok_grant_concurrent(&self, key: TokenKey, mode: Mode) -> Result<(), FsError> {
        if key == barrier_key() || mode == Mode::Nl {
            return Err(FsError::Inval);
        }
        if self.cache.is_tracing() {
            let kind = match key {
                TokenKey::InodeObj { ino } => Some((4, ino)),
                TokenKey::Inode { ino } => Some((3, ino)),
                _ => None,
            };
            if let Some((k, ino)) = kind {
                self.cache.push_event(super::cache::MetaEvent {
                    what: super::cache::MetaOp::Token,
                    loc: Loc::new(0, 0),
                    block_type: k,
                    owner: ino,
                    logical: mode as u64,
                    base: self.locks.get_held(&key).map_or(0, |m| m as u64),
                    lsn: 0,
                });
            }
        }
        self.locks.insert_held_max(key, mode);
        Ok(())
    }

    pub fn tok_changed(&mut self, key: TokenKey, mode: Mode) -> Result<(), FsError> {
        let barrier = key == barrier_key();
        if self.cache.is_tracing() {
            let kind = match key {
                TokenKey::InodeObj { ino } => Some((4, ino)),
                TokenKey::Inode { ino } => Some((3, ino)),
                _ if barrier => Some((1, 0)),
                _ => None,
            };
            if let Some((k, ino)) = kind {
                self.cache.push_event(super::cache::MetaEvent {
                    what: super::cache::MetaOp::Token,
                    loc: Loc::new(0, 0),
                    block_type: k,
                    owner: ino,
                    logical: mode as u64,
                    base: self.locks.get_held(&key).map_or(0, |m| m as u64),
                    lsn: 0,
                });
            }
        }
        if mode == Mode::Nl {
            if barrier && self.locks.contains_held(&key) {
                // Its next holder may change the geometry (disk table):
                // re-read it once the barrier comes back. Everything else
                // stays covered by its own tokens.
                self.reload = true;
                self.has_snaps.store(true, Ordering::Release);
                self.miss.repair_region = None;
            }
            self.cache.drop_key(&key)?;
            self.locks.remove_held(&key);
            self.locks.remove_revoking(&key);
        } else {
            if mode == Mode::Ro
                && self.locks.get_held(&key) == Some(Mode::Xw)
                && self.cache.key_busy(&key)
            {
                return Err(FsError::Inval);
            }
            // Granted anew: the geometry read at mount (or before the
            // barrier was lost) may be out of date.
            if barrier && !self.locks.contains_held(&key) && self.stage == Stage::Ready {
                self.reload = true;
                self.has_snaps.store(true, Ordering::Release);
            }
            self.locks.insert_held(key, mode);
        }
        Ok(())
    }

    /// Peek the token the last operation stopped on without consuming it.
    pub fn peek_want_tok(&self) -> Option<(TokenKey, Mode)> {
        self.locks.take_want().inspect(|&(k, m)| {
            self.locks.set_want(k, m);
        })
    }

    /// Disks of the file system as this node now reaches them (a new
    /// mount request: disks added or removed). Takes effect at the next
    /// operation.
    pub fn set_disks(&mut self, mut disks: Vec<MountDisk>, removed: &[u32]) {
        disks.sort_unstable_by_key(|d| d.index);
        self.disks = disks;
        self.removed = removed.iter().copied().collect();
        if !removed.is_empty() {
            self.miss.dead_index = None;
        }
        if self.stage == Stage::Ready {
            self.reload = true;
        }
    }

    /// Re-read the geometry (descriptor, disk and pool tables), keeping
    /// the allocation state (§18.2): the barrier token came back, and its
    /// holder may have added disks or changed their states.
    fn reload_geometry(&mut self) -> Result<(), FsError> {
        // The disk table may have changed (disk states); the descriptor
        // does not change while mounted. Every step may stop on a missing
        // read and is then repeated, so the cached tables are forgotten
        // once per reload, and the statistic that drops the clean cache
        // comes last (dropping it earlier made the snapshot table miss
        // again, forever).
        if !self.reload_started {
            self.forget_geometry_blocks();
            // The alloc map files may have grown or got copies, and so may
            // the inode file (its map is looked up again).
            self.alloc.clear_segs();
            self.cache.ifile_clear();
            // The barrier's holder may have changed system files that no
            // token covers (a disk added grows the allocation map files):
            // nothing cached is trusted. The barrier's loss synced, so
            // only clean units go.
            self.cache.drop_clean();
            self.link_scan = None;
            self.del_scan = None;
            self.miss.dead_index = None;
            self.reload_started = true;
        }
        let r = self.reload_steps();
        if !matches!(
            r,
            Err(FsError::Need
                | FsError::NeedTok
                | FsError::NeedDisk
                | FsError::NeedCommit
                | FsError::NeedDrain
                | FsError::NeedAlloc)
        ) {
            self.reload_started = false;
        }
        r
    }

    fn reload_steps(&mut self) -> Result<(), FsError> {
        let saved_geo = self.geo.clone();
        let r = self.read_tables_keep(true);
        self.queue_reads();
        if let Err(e) = r {
            self.geo = saved_geo;
            return Err(e);
        }
        // A disk added while mounted that this node does not reach yet:
        // no operation may go on (it could meet a block on it). Not the
        // one this node is adding (it joins when the add is done).
        let adding = usize::from(self.adding.is_some());
        if self
            .geo
            .as_ref()
            .is_some_and(|g| g.disks.len() > self.disks.len() + adding)
        {
            return Err(FsError::NeedDisk);
        }
        // The barrier's holder may have written a newer descriptor (disks
        // added while mounted, the set moved, copies of the blocks it
        // names added); until it did, the old one stays.
        let n = self.geo.as_ref().map_or(0, |g| g.disks.len());
        if self.disks.len() >= n {
            self.refresh_descriptor(n)?;
        }
        // Its journal's blocks may have moved off an emptied disk.
        self.refresh_journal_blocks()?;
        // Snapshots may have come or gone.
        self.load_snaps()?;
        // Free space of the disks that take blocks: a statistic, read
        // without tokens, counted again only when the disks that take
        // blocks changed. Counting on every return of the barrier read
        // every allocation map block each time: a repair, which takes the
        // barrier every few seconds, left the other nodes rereading the
        // maps under their mount lock (chaos: a repair stalled for an
        // hour, the nodes' revokes waiting on the lock).
        // (Compared with the set last counted: a retried reload has the
        // new tables already.)
        let takes = self.taking_disks();
        if self.free_counted.as_ref() == Some(&takes) {
            return Ok(());
        }
        let locking = self.locks.is_enabled();
        self.locks.set_enabled(false);
        let r = self.run(|c| c.count_free());
        self.locks.set_enabled(locking);
        if !matches!(r, Err(FsError::Need)) {
            self.cache.drop_clean();
        }
        self.counted(r?);
        self.free_counted = Some(takes);
        Ok(())
    }

    /// Free space and inodes counted from the maps: this node's count and
    /// the allocation manager's seed (§10.7).
    fn counted(&mut self, c: super::alloc::Counted) {
        self.alloc.set_free_blocks(c.free);
        self.alloc.clear_disk_free();
        let mut by_disk = alloc::collections::BTreeMap::new();
        for s in &c.segs {
            *by_disk.entry(s.disk).or_insert(0u64) += u64::from(s.free);
        }
        for (d, f) in by_disk {
            self.alloc.set_disk_free(d, f);
        }
        self.alloc.with_mgr_mut(|m| {
            m.used_local = c.inos.iter().map(|(_, n)| i64::from(*n)).sum();
            m.seed_segs = c.segs;
            m.seed_inos = c.inos;
            m.recount = false;
        });
    }

    /// The next report to the allocation manager (§10.7): its id (for
    /// [`Self::alloc_summary`]) and the encoded
    /// [`tess_proto::msg::AllocReport`]. Sent with every periodic commit;
    /// may count the maps again first (`Need`: call again).
    pub fn alloc_report(&mut self) -> Result<(u64, AllocReport), FsError> {
        self.ready()?;
        if self.alloc.with_mgr(|m| m.recount) {
            let locking = self.locks.is_enabled();
            self.locks.set_enabled(false);
            let r = self.run(|c| c.count_free());
            self.locks.set_enabled(locking);
            if !matches!(r, Err(FsError::Need)) {
                self.cache.drop_clean();
            }
            self.counted(r?);
        }
        self.alloc_report_quick()
    }

    /// [`Fs::alloc_report`] without recounting maps from disk (for low-space
    /// `NeedAlloc`, `syncfs`, and region revokes, §10.7). Runs under `&self`
    /// since it only reads immutable geometry and locks `AllocState::mgr`.
    pub fn alloc_report_quick(&self) -> Result<(u64, AllocReport), FsError> {
        self.ready()?;
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let disks = geo
            .disks
            .iter()
            .filter(|d| d.status == tess_format::desc::DiskStatus::Ready)
            .map(|d| tess_proto::msg::AllocDisk {
                disk: d.index,
                pool: d.pool,
                segs_per_region: u32::try_from(geo.segs_per_region(d)).unwrap_or(u32::MAX),
            })
            .collect();
        let (n_regions, n_ino_regions) = (geo.n_regions, geo.n_ino_regions);
        let (id, segs, inos, seed) = self.alloc.with_mgr_mut(|m| m.take(ALLOC_REPORT_MAX));
        Ok((
            id,
            AllocReport {
                n_regions,
                n_ino_regions,
                disks,
                segs,
                inos,
                seed,
            },
        ))
    }

    /// Whether another allocation report should be sent at once.
    pub fn alloc_report_due(&self) -> bool {
        self.alloc.with_mgr(|m| m.due(ALLOC_REPORT_MAX))
    }

    /// Whether background `alloc_work` should run immediately to report a
    /// batch of local changes or pre-top-up the dirty-data budget (§10.6, §10.7).
    pub fn alloc_urgent(&self) -> bool {
        let low = self.alloc.free_estimate() < 4096;
        self.alloc.with_mgr(|m| m.urgent(low))
    }

    /// Whether the next `AllocReport` requires a full disk map recount under
    /// exclusive `meta_rwsem` (false during steady-state reporting, §10.7).
    pub fn alloc_needs_recount(&self) -> bool {
        self.alloc.with_mgr(|m| m.recount)
    }

    /// Whether this node has unreported segment or inode changes for `key`
    /// that must be reported before `XW` on `key` is given up (§10.7).
    pub fn alloc_has_region_changes(&self, key: &TokenKey) -> bool {
        self.geo
            .as_ref()
            .is_some_and(|g| self.alloc.with_mgr(|m| m.has_region_changes(key, g)))
    }

    /// The manager's answer to report `id` (`None`: not delivered).
    pub fn alloc_summary(&self, id: u64, sum: Option<tess_proto::msg::AllocSummary>) {
        self.alloc_summary_ext(id, sum.map(|s| (s, Vec::new())));
    }

    /// [`Fs::alloc_summary`] with the peer `XW` region list from `EXT_ALLOC_HELD`.
    pub fn alloc_summary_ext(
        &self,
        id: u64,
        sum: Option<(tess_proto::msg::AllocSummary, Vec<(u16, u32)>)>,
    ) {
        let taking: Vec<u32> = self.taking_disks().iter().map(|(d, _)| *d).collect();
        self.alloc.with_mgr_mut(|m| m.done_ext(id, sum, &taking));
    }

    /// [`Fs::alloc_summary`] with `EXT_ALLOC_HELD` and `EXT_DIRTY_BUDGET` grant.
    pub fn alloc_summary_full(&self, id: u64, sum: Option<tess_proto::catalog::AllocSummaryFull>) {
        let taking: Vec<u32> = self.taking_disks().iter().map(|(d, _)| *d).collect();
        self.alloc.with_mgr_mut(|m| m.done_full(id, sum, &taking));
    }

    /// Physical blocks requested for the next `AllocReport`'s `EXT_DIRTY_BUDGET`.
    pub fn dirty_budget_want(&self) -> u64 {
        self.alloc.with_mgr(|m| m.dirty_want.max(m.dirty_used))
    }

    /// Try to draw `logical_blocks` of unreserved buffered-write space from
    /// this node's granted cluster dirty-data budget (§10.6).
    ///
    /// Returns `true` if the node's current grant covers the write (and
    /// charges `dirty_used`). Returns `false` if the grant is insufficient
    /// and updates `dirty_want` so a quick `AllocReport` can request a top-up
    /// share (bounded by `max_ram_blocks`).
    pub fn dirty_budget_take(&self, logical_blocks: u64, max_ram_blocks: u64) -> bool {
        if logical_blocks == 0 {
            return true;
        }
        let repl = self
            .geo
            .as_ref()
            .map_or(1u64, |g| u64::from(g.repl_data.max(1)));
        let phys = logical_blocks.saturating_mul(repl);
        let max_phys = max_ram_blocks.saturating_mul(repl);
        // Never let unreserved buffered writes exceed the tightest data-taking
        // pool's usable free blocks (above pool 0's metadata reserve or
        // `RESERVE_BLOCKS`) so ENOSPC is always returned synchronously by
        // `write()` instead of asynchronously at writeback (§10.6, §17.1).
        let local_cap = self.geo.as_ref().and_then(|g| {
            let down = self.alloc.down_snapshot();
            let mut by_pool: alloc::collections::BTreeMap<u16, u64> =
                alloc::collections::BTreeMap::new();
            for d in &g.disks {
                if down.contains(&d.index) || !d.takes(super::geo::Use::Data(d.pool)) {
                    continue;
                }
                let f = self.alloc.disk_free_estimate(d.index);
                let e = by_pool.entry(d.pool).or_insert(0);
                *e = e.saturating_add(f);
            }
            let meta_rsv = g.pool0_meta_reserve();
            by_pool
                .into_iter()
                .map(|(p, f)| {
                    let rsv = if p == 0 {
                        meta_rsv.max(super::alloc::RESERVE_BLOCKS)
                    } else {
                        super::alloc::RESERVE_BLOCKS
                    };
                    let margin = crate::allocmgr::dirty_safety_margin(f);
                    f.saturating_sub(rsv.saturating_add(margin))
                })
                .min()
        });
        self.alloc.with_mgr_mut(|m| {
            let next = m.dirty_used.saturating_add(phys);
            let within_local = local_cap.is_none_or(|c| next <= c);
            let step = m.dirty_grant.clamp(
                super::alloc::DIRTY_BUDGET_CHUNK,
                super::alloc::DIRTY_BUDGET_MAX_STEP,
            );
            let clamp_want = |target: u64| {
                let mut w = if max_phys > 0 {
                    target.min(max_phys)
                } else {
                    target
                };
                if let Some(c) = local_cap {
                    w = w.min(c);
                }
                w
            };
            if next <= m.dirty_grant && within_local {
                m.dirty_used = next;
                let keep = next
                    .saturating_mul(2)
                    .saturating_add(super::alloc::DIRTY_BUDGET_CHUNK);
                m.dirty_want = m.dirty_want.max(m.dirty_grant.min(keep)).max(next);
                // Once usage reaches 75% of the current grant, arm an
                // asynchronous background top-up before `write()` hits 100%
                // and stalls, bounded to half of tightest-pool headroom so a
                // single node never pre-hoards a nearly-full pool away from
                // peers (§10.6).
                if m.dirty_grant > 0 && next.saturating_mul(4) >= m.dirty_grant.saturating_mul(3) {
                    let pre_cap = local_cap.map_or(u64::MAX, |c| c / 2);
                    let target = clamp_want(m.dirty_grant.saturating_add(step)).min(pre_cap);
                    if target > m.dirty_grant {
                        m.dirty_want = m.dirty_want.max(target);
                        m.dirty_topup_armed = true;
                    }
                }
                true
            } else {
                let chunk = phys.max(step);
                let target = m.dirty_used.saturating_add(chunk);
                m.dirty_want = clamp_want(target);
                m.dirty_topup_armed = false;
                false
            }
        })
    }

    /// Release `logical_blocks` of unreserved buffered-write space back to
    /// this node's dirty-data budget after writeback, truncate or eviction (§10.6).
    pub fn dirty_budget_release(&self, logical_blocks: u64) {
        if logical_blocks == 0 {
            return;
        }
        let repl = self
            .geo
            .as_ref()
            .map_or(1u64, |g| u64::from(g.repl_data.max(1)));
        let phys = logical_blocks.saturating_mul(repl);
        self.alloc.with_mgr_mut(|m| {
            m.dirty_used = m.dirty_used.saturating_sub(phys);
            if m.dirty_used == 0 {
                m.dirty_want = 0;
                m.dirty_topup_armed = false;
            } else if m.dirty_want > m.dirty_grant && !m.dirty_topup_armed {
                m.dirty_want = m.dirty_used;
            }
        });
    }

    /// Current `(dirty_used, dirty_grant)` in physical blocks (for tests/metrics).
    pub fn dirty_budget_state(&self) -> (u64, u64) {
        self.alloc.with_mgr(|m| (m.dirty_used, m.dirty_grant))
    }

    /// The disks that take new blocks, as the free space counts them.
    fn taking_disks(&self) -> Vec<(u32, u64)> {
        self.geo
            .as_ref()
            .map(|g| {
                g.disks
                    .iter()
                    .filter(|d| d.status == tess_format::desc::DiskStatus::Ready)
                    .map(|d| (d.index, d.n_blocks))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Drop the cached descriptor and table blocks.
    fn forget_geometry_blocks(&mut self) {
        let Some(geo) = self.geo.as_ref() else { return };
        let bs = geo.block_size() as u64;
        if let Some(desc) = self.desc.as_ref() {
            for a in [desc.disk_table.addr[0], desc.pool_table.addr[0]] {
                // (Their other copies are not cache units.)
                if let Ok(off) = geo.byte_off(a) {
                    self.cache.forget_range(a.disk, off, bs);
                }
            }
        }
        // The snapshot table, whose block has no token of its own (it
        // changes only under the barrier in XW).
        if let Some(a) = self.snaptab_addr
            && let Ok(off) = geo.byte_off(a)
        {
            self.cache.forget_range(a.disk, off, bs);
        }
    }

    /// Forget every metadata token (expel, unmount).
    pub fn toks_lost(&mut self) {
        self.locks.clear();
    }

    /// Make replay of this node's journal a no-op (after [`Fs::sync`]):
    /// required before giving up the metadata token, since other nodes
    /// may then change what the newest commit group logged.
    pub fn checkpoint(&mut self) -> Result<(), FsError> {
        self.no_open_commit()?;
        if self.failed {
            return Err(FsError::Io);
        }
        if self.cache.dirty_bytes() > 0 {
            self.why = "checkpoint with uncommitted metadata";
            return Err(FsError::Inval);
        }
        self.list_misses(false)?;
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let j = self.jnl.as_mut().ok_or(FsError::Stale)?;
        let ios = j.checkpoint(geo)?;
        self.queue.extend(ios);
        self.replay_keys.clear();
        self.replay_untagged = None;
        Ok(())
    }

    /// [`Fs::checkpoint`] for giving up metadata token `key` alone
    /// (§9.3), whatever else is dirty: the units `key` covers are clean
    /// and committed, so once replaying this journal applies nothing its
    /// next holder may change them; units of other keys dirtied meanwhile
    /// stay dirty for the next commit (they are in no group yet: the
    /// empty group loses nothing of them). `false`: not settled (a unit
    /// of `key` is dirty or its commit runs, or what
    /// [`Fs::revoke_needs_commit`] names for every key): commit first.
    /// A revoke then never commits under the mount lock for what other
    /// operations dirtied while its commit's I/O ran without it (each
    /// such commit flushed the data disks, seconds after a large write).
    pub fn checkpoint_key(&mut self, key: &TokenKey) -> Result<bool, FsError> {
        self.no_open_commit()?;
        if self.failed {
            return Err(FsError::Io);
        }
        if self.all_need_commit() || self.cache.key_busy(key) {
            return Ok(false);
        }
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let j = self.jnl.as_mut().ok_or(FsError::Stale)?;
        let ios = j.checkpoint(geo)?;
        self.queue.extend(ios);
        self.replay_keys.clear();
        self.replay_untagged = None;
        Ok(true)
    }

    /// Whether giving up metadata token `key` (held in XW) must first
    /// commit and checkpoint (§9.3): a unit it covers is dirty or its
    /// commit still runs, or a replay of this journal may apply an image
    /// of one (written before the next holder changes it, the replay
    /// would revert that). Else the token goes at once: whatever this
    /// node changed under it is durable home (the full group a replay
    /// starts from flushed every disk first).
    pub fn revoke_needs_commit(&self, key: &TokenKey) -> bool {
        self.revoke_all_need_commit() || self.key_needs_commit(key)
    }

    /// Global conditions forcing any key revoke to commit/checkpoint. Unlike
    /// [`Fs::all_need_commit`] (used by `checkpoint_key`, which must write to
    /// the journal), an unrelated in-flight commit (`commit_open.is_some()`)
    /// does not force clean keys outside that commit to wait: every unit of
    /// the in-flight commit is pinned (`cache.key_busy`) and every key from
    /// both older un-checkpointed groups and the in-flight commit stays
    /// protected in `replay_keys` until `sync_end(ok=true)`.
    fn revoke_all_need_commit(&self) -> bool {
        self.jnl.is_none()
            || self.failed
            || self.cache.any_unsettled()
            || self.alloc.has_down()
            || !self.miss.pending.is_empty()
    }

    /// The part of [`Fs::checkpoint_key`] that holds for every key
    /// alike: no journal, a failed or open commit, unfolded quota, a dirty
    /// unit without a token, frees waiting on a down disk, or missed copies
    /// to note.
    fn all_need_commit(&self) -> bool {
        self.commit_open.is_some() || self.revoke_all_need_commit()
    }

    /// Effective conservative `replay_from()` accounting for an in-flight
    /// `sync_begin` commit whose `images_from` has not landed on disk yet.
    fn effective_replay_from(&self) -> Option<u64> {
        let cur = self.jnl.as_ref().and_then(Journal::replay_from);
        match self.commit_prev_from {
            Some(Some(prev)) => Some(match cur {
                Some(c) => prev.min(c),
                None => prev,
            }),
            _ => cur,
        }
    }

    /// The part of [`Fs::revoke_needs_commit`] about `key`: a unit it
    /// covers is dirty or pinned, or a replay of this journal may apply an
    /// image under it.
    fn key_needs_commit(&self, key: &TokenKey) -> bool {
        if self.cache.key_busy(key) {
            return true;
        }
        let Some(from) = self.effective_replay_from() else {
            return false;
        };
        from == 0
            || self.replay_untagged.is_some_and(|l| l >= from)
            || self.replay_keys.get(key).is_some_and(|l| *l >= from)
    }

    /// Whether a read asked for under metadata token `key` has not ended
    /// (§9.4): wanted by an operation, queued, or running without the
    /// mount lock. The token is not given up meanwhile: a unit in the
    /// cache implies its token, and a read that ended after the token
    /// went would install a unit no token covers, which stays when the
    /// token comes back and another node changed it in between. The
    /// embedder runs the queue ([`Fs::pop_io`]) and waits for the running
    /// reads ([`Fs::read_end`]) first.
    pub fn tok_reads_pending(&self, key: &TokenKey) -> bool {
        if self.cache.key_reading(key) {
            return true;
        }
        self.queue.iter().any(|io| {
            let IoReq::Read { loc, len, .. } = io else {
                return false;
            };
            let unit = self.rq.redirect.get(loc).copied().unwrap_or(*loc);
            let one = [ReadPart::plain(*len)];
            let parts = self
                .rq
                .merged
                .get(&(unit, *len))
                .and_then(VecDeque::front)
                .map_or(&one[..], Vec::as_slice);
            let mut at = 0u64;
            parts.iter().any(|p| {
                let l = Loc::new(unit.disk, unit.off + at);
                at += u64::from(p.len);
                p.tag == Some(*key) || self.cache.tagged(l, key)
            })
        })
    }

    /// Drop `key`'s units from the cache as a revoke to `Nl` would, if that
    /// needs no commit first ([`Fs::revoke_needs_commit`]); whether it did
    /// (the caller then gives the token up).
    pub fn drop_key(&mut self, key: TokenKey) -> bool {
        !self.revoke_needs_commit(&key)
            && !self.tok_reads_pending(&key)
            && self.tok_changed(key, Mode::Nl).is_ok()
    }

    /// Withdraw after an I/O error (§15.5): every cached unit goes, dirty
    /// ones too (another node replays the journal; what was not committed
    /// is lost, as in a crash), and nothing queued is written.
    pub fn withdraw(&mut self) {
        self.failed = true;
        self.cache.drop_all();
        self.queue.clear();
        self.queued_reads = 0;
        self.locks.clear();
    }

    /// Forget all cached metadata (the metadata token was lost: another
    /// node may change it). Dirty metadata must have been synced.
    pub fn invalidate(&mut self) -> Result<(), FsError> {
        if self.cache.dirty_bytes() > 0 {
            return Err(FsError::Inval);
        }
        self.cache.drop_clean();
        Ok(())
    }

    /// Add a disk to the file system: mounted by this handle alone (the
    /// caller checked that no node has it mounted, like fsck) or mounted
    /// on any number of nodes (under the barrier token in `XW`: every node
    /// re-reads the disk table before its next operation, §18.2). Build its
    /// alloc map segments in its pool's map (one transaction per region),
    /// append it to the disk table, then commit and checkpoint and queue
    /// the new descriptor (one more disk, next generation) on the new
    /// descriptor set. The caller writes the new disk's labels after
    /// these writes and adds it to the configuration. Each step is
    /// skipped when done already, so a call interrupted by `Need` is
    /// simply repeated.
    pub fn add_disk(&mut self, new_disk: &NewDisk, now: Ts) -> Result<(), FsError> {
        use tess_format::desc::{DiskStatus, DiskUsage};
        self.ready()?;
        // The disk table as it is now: another node may have added a disk
        // since this mount last held the barrier (it reads the table again
        // when it gets the barrier back). The embedder opened that disk
        // first (§18.3); with the old table the mount's disks and the
        // table differed and the add failed.
        self.run(|_| Ok(()))?;
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let bs = geo.block_size() as u64;
        let index = geo.disks.len() as u32 + 1;
        let why = if self.disks.len() as u32 + 1 != index {
            Some("the mount's disks and the disk table differ")
        } else if new_disk.data_end <= new_disk.data_start {
            Some("the disk has no data area")
        } else if !geo.pools.iter().any(|p| p.id == new_disk.pool) {
            Some("no such pool")
        } else if new_disk.pool != 0 && new_disk.usage != DiskUsage::DataOnly {
            Some("a disk of a pool other than system holds data only")
        } else {
            None
        };
        if let Some(w) = why {
            self.why = w;
            return Err(FsError::Inval);
        }
        let n_blocks = (new_disk.data_end - new_disk.data_start) / bs;
        let reserve = super::mkfs::DESC_AREA.div_ceil(bs);
        if n_blocks <= reserve + 1 {
            self.why = "the disk is too small";
            return Err(FsError::Inval);
        }
        // The disk joins the geometry suspended (nothing allocates on it)
        // until its segments and table entry exist.
        let mut g = geo.clone();
        g.disks.push(Disk {
            index,
            data_start: new_disk.data_start,
            n_blocks,
            fg: new_disk.fg,
            pool: new_disk.pool,
            usage: new_disk.usage,
            status: DiskStatus::Suspended,
            rgen: 0,
        });
        let saved = self.geo.replace(g);
        self.adding = Some(index);
        let r = self.add_disk_steps(index, new_disk, n_blocks, reserve, now);
        self.adding = None;
        match r {
            Ok(()) => {
                if let Some(d) = self
                    .geo
                    .as_mut()
                    .and_then(|g| g.disks.iter_mut().find(|d| d.index == index))
                {
                    d.status = DiskStatus::Ready;
                }
                self.disks.push(MountDisk {
                    index,
                    nsd_id: new_disk.nsd_id,
                    data_start: new_disk.data_start,
                });
                let added = n_blocks - reserve;
                self.alloc
                    .set_free_blocks(self.alloc.free_blocks().saturating_add(added));
                let cur_d = self.alloc.disk_free_estimate(index);
                self.alloc.set_disk_free(index, cur_d.saturating_add(added));
                Ok(())
            }
            Err(e) => {
                self.geo = saved;
                Err(e)
            }
        }
    }

    fn add_disk_steps(
        &mut self,
        index: u32,
        new_disk: &NewDisk,
        n_blocks: u64,
        reserve: u64,
        _now: Ts,
    ) -> Result<(), FsError> {
        use tess_format::desc::{DiskAvail, DiskStatus};
        use tess_format::region::{Segment, SegmentInfo};
        let geo = self.geo.clone().ok_or(FsError::Stale)?;
        let d = *geo.disk(index)?;
        let cap = geo.seg_capacity();
        let segs = geo.segs_per_region(&d);
        // 1. Alloc map segments, one region per transaction.
        for r in 0..geo.n_regions {
            let (first, end) = geo.region_blocks(&d, r);
            self.run(|c| {
                // Mounted elsewhere too: every node re-reads the geometry
                // before its next operation.
                c.need(barrier_key(), Mode::Xw)?;
                for k in 0..segs {
                    let sf = first + k * cap;
                    if sf >= end {
                        break;
                    }
                    let (map, logical) = c.geo.seg_logical(r, index, k)?;
                    if c.bmap(map, logical, Create::No)?.is_some() {
                        continue;
                    }
                    let m = c
                        .bmap(map, logical, Create::Meta)?
                        .ok_or(FsError::Corrupt)?;
                    let g = c.inode(map)?.generation;
                    let exp = c.expect(BlockType::Alloc, map, g, logical);
                    let info = SegmentInfo {
                        region: r,
                        disk: index,
                        first_block: sf,
                        n_blocks: (end - sf).min(cap) as u32,
                        sub_shift: c.geo.sub_shift,
                    };
                    let s = c.geo.subs_per_block();
                    c.new_block(&m.ptr, &exp, 0, |pl| {
                        let mut seg = Segment::init(pl, info)?;
                        // The descriptor area at the start of the disk.
                        for b in sf..(sf + u64::from(info.n_blocks)).min(reserve) {
                            seg.set_range((b - sf) as u32, 0, s, true, false)?;
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            })?;
            // Commit before the dirty metadata outgrows the journal.
            if self.needs_sync() {
                self.sync()?;
            }
        }
        // 2. The disk table entry.
        let entry = DiskEntry {
            nsd_id: new_disk.nsd_id,
            pool: new_disk.pool,
            usage: new_disk.usage,
            avail: DiskAvail::Up,
            status: DiskStatus::Ready,
            fg: [new_disk.fg, 0, 0],
            size_sub: n_blocks << geo.sub_shift,
            repair_gen: 0,
            added_gen: 1,
        };
        let ta = self.desc.as_ref().ok_or(FsError::Stale)?.disk_table;
        self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let exp = tess_format::block::Expect {
                block_type: BlockType::DiskTab,
                fs_id_lo: c.geo.fs_id_lo,
                owner_ino: sysino::DISKTAB,
                owner_gen: 1,
                logical: 0,
            };
            c.block_mut(&ta, &exp, |pl| {
                let mut v: Vec<DiskEntry> = Vec::new();
                decode_table::<DiskEntry>(pl, &mut |_, e| {
                    v.push(e);
                    Ok(())
                })?;
                if v.iter().any(|e| e.nsd_id == entry.nsd_id) {
                    return Ok(());
                }
                if v.len() as u32 + 1 != index {
                    return Err(FsError::Corrupt);
                }
                v.push(entry);
                tess_format::systab::encode_table(pl, v.iter())?;
                Ok(())
            })
        })?;
        // 3. Durable and checkpointed, then the descriptor.
        self.sync()?;
        self.checkpoint()?;
        self.write_descriptor(index, true)
    }

    /// Queue the descriptor of a file system that now has `n` disks
    /// (next generation) on its descriptor set, picked again (§7.2): the
    /// disks of the old set that are up stay, failure groups it lacks get
    /// one. The inactive slot of disks holding the committed one, slot A
    /// (B zeroed) on the others; the old set's other disks keep theirs (a
    /// majority of the new set holds the newer generation once written).
    fn write_descriptor(&mut self, n: u32, reread: bool) -> Result<(), FsError> {
        // Another node may have written one meanwhile.
        if reread {
            self.reread_descriptor()?;
        }
        let geo = self.geo.as_ref().ok_or(FsError::Stale)?;
        let mut desc = self.desc.as_deref().ok_or(FsError::Stale)?.clone();
        let (old, k) = desc.desc_set();
        let old = old.get(..k).unwrap_or(&[]).to_vec();
        let mut g = geo.clone();
        g.disks.retain(|d| d.index <= n);
        let down = self.alloc.down_snapshot();
        let set = super::geo::pick_desc_set(&g, &down, &old);
        if set.is_empty() {
            self.why = "no disk can hold the descriptor";
            return Err(FsError::Inval);
        }
        desc.n_disks = n;
        desc.desc_gen += 1;
        desc.desc_disks = [0; tess_format::desc::MAX_DESC_DISKS];
        for (s, d) in desc.desc_disks.iter_mut().zip(&set) {
            *s = *d;
        }
        let mut b = alloc::vec![0u8; DESC_BLOCK_SIZE];
        desc.encode_block(&mut b)?;
        let mut ios = Vec::new();
        let mut active = Vec::new();
        for i in &set {
            let d = g.disk(*i)?;
            let cur = self
                .desc_active
                .iter()
                .find(|(x, _)| x == i)
                .and_then(|(_, a)| *a);
            match cur {
                Some(a) => {
                    ios.push(IoReq::Write {
                        loc: Loc::new(d.index, d.data_start + if a == 0 { DESC_SLOT_B } else { 0 }),
                        data: b.clone(),
                        alt: Alts::NONE,
                    });
                    active.push((*i, Some(1 - a)));
                }
                None => {
                    ios.push(IoReq::Write {
                        loc: Loc::new(d.index, d.data_start),
                        data: b.clone(),
                        alt: Alts::NONE,
                    });
                    ios.push(IoReq::Zero {
                        loc: Loc::new(d.index, d.data_start + DESC_SLOT_B),
                        len: DESC_BLOCK_SIZE as u64,
                        alt: Alts::NONE,
                    });
                    active.push((*i, Some(0)));
                }
            }
        }
        for i in &set {
            ios.push(IoReq::Flush { disk: *i });
        }
        // The slots written hold the committed one from now on; the
        // cached copies of them are stale.
        for i in &set {
            if let Ok(d) = g.disk(*i) {
                self.cache
                    .forget_range(*i, d.data_start, DESC_SLOT_B + DESC_BLOCK_SIZE as u64);
            }
        }
        self.foreign.store(true, Ordering::Release);
        self.queue.extend(ios);
        self.desc_active = active;
        self.desc = Some(Box::new(desc));
        Ok(())
    }

    /// Set the descriptor's `SNAP_SPACES` incompat bit (§18.4) unless it
    /// is: before anything builds without it would misread (independent
    /// filesets, fileset snapshots, slots past 16, ids from 2^15 on). The
    /// caller holds the barrier.
    pub(super) fn need_snap_spaces(&mut self) -> Result<(), FsError> {
        self.need_incompat(tess_format::desc::features::INCOMPAT_SNAP_SPACES)
    }

    pub(super) fn need_incompat(&mut self, bit: u64) -> Result<(), FsError> {
        if self.desc.as_ref().is_some_and(|d| d.incompat & bit != 0) {
            return Ok(());
        }
        self.reread_descriptor()?;
        if self.desc.as_ref().is_some_and(|d| d.incompat & bit != 0) {
            return Ok(());
        }
        if let Some(d) = self.desc.as_mut() {
            d.incompat |= bit;
        }
        let n = self.geo.as_ref().map_or(0, |g| g.disks.len() as u32);
        self.sync()?;
        self.checkpoint()?;
        self.write_descriptor(n, false)
    }

    /// Grow the file system to `target` log slots (§18.3), mounted (other
    /// nodes may have it mounted too) or alone. Each new slot gets its
    /// journal, sized as slot 0's (the log zeroed, then an empty
    /// missed-update list), and an entry in the journal table, all under
    /// the barrier; the descriptor's next generation names the count last.
    /// A journal mapped by an add that stopped part way is kept and
    /// completed. Returns the count, which is never lowered.
    pub fn add_slots(&mut self, target: u32, now: Ts) -> Result<u32, FsError> {
        self.ready()?;
        // The geometry as it is now: another node may have added slots
        // since this mount last held the barrier (the count comes with
        // the descriptor it reads when it gets the barrier back).
        self.run(|_| Ok(()))?;
        let have = self.geo.as_ref().ok_or(FsError::Stale)?.log_slots;
        if target <= have {
            return Ok(have);
        }
        if target > super::geo::MAX_LOG_SLOTS {
            self.why = "at most 32 log slots";
            return Err(FsError::Inval);
        }
        let size = self.run(|c| Ok(Self::slot_entry(c, 0)?.size))?;
        let bs = self.geo.as_ref().ok_or(FsError::Stale)?.block_size() as u64;
        let log = size / bs;
        for s in have..target {
            self.add_slot_journal(s as u16, log, size, now)?;
        }
        self.sync()?;
        self.checkpoint()?;
        // The descriptor as it is on disk (read once: each read drops the
        // cached one), then its next generation with the count.
        self.reread_descriptor()?;
        let n = self.geo.as_ref().map_or(0, |g| g.disks.len() as u32);
        if self.desc.as_ref().ok_or(FsError::Stale)?.log_slots < target {
            if let Some(d) = self.desc.as_mut() {
                d.log_slots = target;
            }
            self.write_descriptor(n, false)?;
        }
        if let Some(g) = self.geo.as_mut() {
            g.log_slots = g.log_slots.max(target);
        }
        Ok(target)
    }

    /// Raise the file system to at least `target_regions` inode allocation map
    /// regions (§18.3, GPFS `mmchfs --inode-limit`), mounted (other nodes may
    /// have it mounted too) or alone. Returns the resulting `n_ino_regions`.
    pub fn set_max_inodes(&mut self, target_regions: u32) -> Result<u32, FsError> {
        let mut cursor = 0;
        loop {
            let (n, done) = self.set_max_inodes_step(target_regions, &mut cursor)?;
            if done {
                return Ok(n);
            }
        }
    }

    /// Bounded step of [`Self::set_max_inodes`]: maps at most 8 new `InoAlloc`
    /// blocks per call so each kernel `TESS_RUN` pins a small bounded set of
    /// tokens and yields the mount lock between batches, then commits and
    /// publishes the descriptor once `*cursor >= target_regions`.
    pub fn set_max_inodes_step(
        &mut self,
        target_regions: u32,
        cursor: &mut u32,
    ) -> Result<(u32, bool), FsError> {
        self.ready()?;
        self.run(|_| Ok(()))?;
        let have = self.geo.as_ref().ok_or(FsError::Stale)?.n_ino_regions;
        if target_regions <= have {
            return Ok((have, true));
        }
        if target_regions > super::mkfs::MAX_INO_REGIONS {
            self.why = "at most 1048576 inode regions";
            return Err(FsError::Inval);
        }
        let from = (*cursor).max(have);
        if from < target_regions {
            // Keep each transaction well under the smallest (2 MiB) journal
            // and `TESS_MAX_TOK_ROUNDS`.
            const BATCH: u32 = 8;
            let to = from.saturating_add(BATCH).min(target_regions);
            self.add_ino_map_batch(from, to)?;
            if self.needs_sync() {
                self.sync()?;
            }
            *cursor = to;
            return Ok((have, false));
        }
        self.sync()?;
        self.checkpoint()?;
        self.reread_descriptor()?;
        let n = self.geo.as_ref().map_or(0, |g| g.disks.len() as u32);
        let final_regions = self
            .desc
            .as_ref()
            .ok_or(FsError::Stale)?
            .n_ino_regions
            .max(target_regions);
        if self.desc.as_ref().ok_or(FsError::Stale)?.n_ino_regions < final_regions {
            if let Some(d) = self.desc.as_mut() {
                d.n_ino_regions = final_regions;
            }
            self.write_descriptor(n, false)?;
        }
        if let Some(g) = self.geo.as_mut() {
            g.n_ino_regions = g.n_ino_regions.max(final_regions);
        }
        self.alloc.grow_ino_regions(final_regions);
        self.alloc.with_mgr_mut(|m| {
            for r in have..final_regions {
                m.seed_inos.push((r, 0));
            }
        });
        Ok((final_regions, true))
    }

    #[inline(never)]
    fn add_ino_map_batch(&mut self, from: u32, to: u32) -> Result<(), FsError> {
        use tess_format::inomap::{INOS_PER_REGION, InoMap};
        self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let g = c.inode(sysino::INO_ALLOC)?.generation;
            for r in from..to {
                if c.bmap(sysino::INO_ALLOC, u64::from(r), Create::No)?
                    .is_some()
                {
                    continue;
                }
                let m = c
                    .bmap(sysino::INO_ALLOC, u64::from(r), Create::Meta)?
                    .ok_or(FsError::Corrupt)?;
                let exp = c.expect(BlockType::InoAlloc, sysino::INO_ALLOC, g, u64::from(r));
                let first = u64::from(r) * u64::from(INOS_PER_REGION);
                c.new_block(&m.ptr, &exp, 0, |pl| {
                    InoMap::init(pl, r, first, INOS_PER_REGION)?;
                    Ok(())
                })?;
            }
            let mut d = c.inode(sysino::INO_ALLOC)?;
            let len = u64::from(to) * c.geo.block_size() as u64;
            if d.size < len {
                d.size = len;
                c.put_inode(sysino::INO_ALLOC, &d)?;
            }
            Ok(())
        })
    }

    /// The journal of new slot `slot` (inode `JOURNAL_BASE + slot`): `log`
    /// blocks of log, then the missed-update list, then its journal table
    /// entry. Each step is skipped where an earlier add did it.
    #[inline(never)]
    fn add_slot_journal(&mut self, slot: u16, log: u64, size: u64, now: Ts) -> Result<(), FsError> {
        use super::geo::MISSED_BLOCKS;
        use super::mkfs::sys_inode;
        let ino = sysino::JOURNAL_BASE + u64::from(slot);
        let total = log + MISSED_BLOCKS;
        self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            match c.inode(ino) {
                Ok(_) => Ok(()),
                Err(FsError::Stale) => {
                    // The inode file block may not exist yet (large
                    // inodes: journals past the ones mkfs made).
                    let lb = ino / c.geo.inodes_per_block();
                    if lb > 0 && c.bmap(sysino::INODE_FILE, lb, Create::No)?.is_none() {
                        init_record(c, ino)?;
                    }
                    c.put_inode(ino, &sys_inode(mode::S_IFREG, now))
                }
                Err(e) => Err(e),
            }
        })?;
        // A batch of blocks per transaction: the dirty metadata stays
        // within the journal.
        const BATCH: u64 = 32;
        let mut from = 0;
        while from < total {
            let to = (from + BATCH).min(total);
            self.run(|c| {
                c.need(barrier_key(), Mode::Xw)?;
                for l in from..to {
                    if c.bmap(ino, l, Create::No)?.is_some() {
                        continue;
                    }
                    if l < log {
                        // A system file's block is metadata; zeroed before
                        // it is used, as at mkfs.
                        c.bmap(ino, l, Create::Data)?;
                        continue;
                    }
                    let m = c.bmap(ino, l, Create::Meta)?.ok_or(FsError::Corrupt)?;
                    let g = c.inode(ino)?.generation;
                    let exp = c.expect(BlockType::Mul, ino, g, l);
                    c.new_block(&m.ptr, &exp, 0, |pl| {
                        Ok(encode_table::<tess_format::systab::MissedEntry>(
                            pl,
                            [].iter(),
                        )?)
                    })?;
                }
                Ok(())
            })?;
            if self.needs_sync() {
                self.sync()?;
            }
            from = to;
        }
        self.run(|c| {
            c.need(barrier_key(), Mode::Xw)?;
            let mut d = c.inode(ino)?;
            let len = total * c.geo.block_size() as u64;
            if d.size < len {
                d.size = len;
                c.put_inode(ino, &d)?;
            }
            let (a, exp) = Self::jnltab(c)?;
            c.block_mut(&a, &exp, |pl| {
                let mut v: Vec<JournalSlot> = Vec::new();
                decode_table::<JournalSlot>(pl, &mut |_, e| {
                    v.push(e);
                    Ok(())
                })?;
                if v.iter().any(|e| e.slot == slot) {
                    return Ok(());
                }
                v.push(JournalSlot {
                    slot,
                    state: SlotState::Clean,
                    node_id: 0,
                    journal_ino: ino,
                    size,
                    last_mount_ns: 0,
                    last_clean_lsn: 0,
                });
                encode_table(pl, v.iter())?;
                Ok(())
            })
        })
    }

    pub fn unmount(&mut self, now: Ts) -> Result<(), FsError> {
        if self.stage == Stage::Unmounted {
            return Ok(());
        }
        self.ready()?;
        self.sync()?;
        self.set_slot_state(SlotState::Clean, now)?;
        self.sync()?;
        // Others may change the journal table and everything else after
        // this: a later replay of this slot must apply nothing.
        self.checkpoint()?;
        self.stage = Stage::Unmounted;
        Ok(())
    }
}

/// Largest read `queue_reads` merges adjacent units into.
const MERGE_MAX: u64 = 256 * 1024;

/// `first` and the writes after it in `queue` that follow it on its disk
/// and on the disk of each of its copies, as one write of up to
/// [`MERGE_MAX`] bytes (a commit's units of one block and of adjacent
/// blocks: with metadata copies, each was a synchronous I/O of its own on
/// every copy). Everything else goes alone; the order of the queue is
/// kept. A copy such a write misses is reported for its whole length
/// ([`Fs::missed_copy`]).
fn merge_writes(first: IoReq, queue: &mut VecDeque<IoReq>) -> IoReq {
    let IoReq::Write { loc, mut data, alt } = first else {
        return first;
    };
    while let Some(IoReq::Write {
        loc: l,
        data: d,
        alt: a,
    }) = queue.front()
    {
        let at = data.len() as u64;
        if l.disk != loc.disk
            || loc.off + at != l.off
            || *a != alt.shifted(at)
            || (data.len() + d.len()) as u64 > MERGE_MAX
            || data.try_reserve(d.len()).is_err()
        {
            break;
        }
        if let Some(IoReq::Write { data: d, .. }) = queue.pop_front() {
            data.extend_from_slice(&d);
        }
    }
    IoReq::Write { loc, data, alt }
}

/// The I/O of a commit run without the mount lock ([`Fs::sync_begin`]):
/// journal pages, a flush, the units home, a flush, in this order.
#[derive(Debug)]
pub struct CommitIo {
    id: u64,
    ios: VecDeque<IoReq>,
}

impl CommitIo {
    /// The next I/O, adjacent writes merged as [`Fs::pop_io`] does.
    pub fn pop_io(&mut self) -> Option<IoReq> {
        let first = self.ios.pop_front()?;
        Some(merge_writes(first, &mut self.ios))
    }

    /// Whether the next queued I/O is a write (so the caller can batch
    /// consecutive writes before any flush barrier).
    pub fn peek_is_write(&self) -> bool {
        matches!(self.ios.front(), Some(IoReq::Write { .. }))
    }
}

/// Inode file blocks mapped at once when it grows (4096 inodes, 4 MiB):
/// growing changes the inode file's record and indirect blocks, which
/// every node reads, so it takes the inode file's object token from every
/// other node.
pub(super) const IFILE_GROW: u64 = 64;

/// Creates read the record unit of each new inode: when it is not cached,
/// read with it the following units of its inode file block whose tokens
/// this node holds (token prefetch got those of its next inodes), in one
/// read instead of one per unit.
pub(super) fn prefetch_recs<L: LockBackend>(c: &mut Ctx<'_, L>, ino: u64) -> Result<(), FsError> {
    if c.view.is_some() {
        return Ok(());
    }
    let (loc, _) = c.inode_loc(ino)?;
    if c.cache.contains(loc) || c.tx.has(loc) {
        return Ok(());
    }
    let ipb = c.geo.inodes_per_block();
    let (isz, sub) = (c.geo.inode_size as u64, c.geo.sub_size());
    let per_unit = (sub / isz).max(1);
    let blk_start = (ino / ipb) * ipb;
    let units_per_blk = (ipb / per_unit).max(1);
    let cur_u = (ino - blk_start) / per_unit;
    let (base_loc, _) = c.inode_loc(blk_start)?;
    let base_alt = c.cache.alts_of(base_loc);

    let can_coalesce = |c: &Ctx<'_, L>, u: u64| -> Option<(Loc, TokenKey)> {
        let u_ino = blk_start + u * per_unit;
        if u_ino < sysino::FIRST_USER {
            return None;
        }
        let key = c.rec_key(u_ino)?;
        if c.locks.is_enabled() && !c.locks.covers(&key, Mode::Ro) {
            return None;
        }
        let l = Loc::new(base_loc.disk, base_loc.off + u * sub);
        (!c.cache.contains(l)).then_some((l, key))
    };

    let mut lo = cur_u;
    while lo > 0 {
        if can_coalesce(c, lo - 1).is_some() {
            lo -= 1;
        } else {
            break;
        }
    }
    let mut hi = cur_u;
    while hi + 1 < units_per_blk {
        if can_coalesce(c, hi + 1).is_some() {
            hi += 1;
        } else {
            break;
        }
    }
    for u in lo..=hi {
        if u == cur_u {
            continue;
        }
        if let Some((l, key)) = can_coalesce(c, u) {
            c.cache.set_alts(l, base_alt.shifted(u * sub));
            c.cache.tag(l, key);
            c.want_read(l, sub as usize, Some(key))?;
        }
    }
    Ok(())
}

#[inline(never)]
fn grow_inode_file<L: LockBackend>(c: &mut Ctx<'_, L>, lb: u64, last: u64) -> Result<u64, FsError> {
    c.bmap(sysino::INODE_FILE, lb, Create::Data)?;
    if c.pool0_meta_low() {
        return Ok(lb + 1);
    }
    let spec_sp = c.savepoint();
    let mut end = lb + 1;
    for b in (lb + 1)..last {
        if c.pool0_meta_low() {
            break;
        }
        if c.bmap(sysino::INODE_FILE, b, Create::No)?.is_some() {
            break;
        }
        match c.bmap(sysino::INODE_FILE, b, Create::Data) {
            Ok(_) => end = b + 1,
            Err(FsError::NoSpace) => {
                // Speculative preallocation hit physical exhaustion (stale
                // summary or no manager): roll back all speculative blocks so
                // the remaining metadata reserve stays free for directory and
                // indirect blocks.
                c.rollback(spec_sp);
                return Ok(lb + 1);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(end)
}

/// Prepare the record of a newly allocated inode; returns its generation.
fn ifile_is_mapped<L: LockBackend>(c: &mut Ctx<'_, L>, lb: u64) -> Result<bool, FsError> {
    if lb == 0 {
        return Ok(true);
    }
    if c.view.is_none() && c.cache.ifile_get(lb).is_some() {
        c.need(
            TokenKey::InodeObj {
                ino: sysino::INODE_FILE,
            },
            Mode::Ro,
        )?;
        return Ok(true);
    }
    if let Some(m) = c.bmap(sysino::INODE_FILE, lb, Create::No)? {
        if !c.ifile_changed && c.view.is_none() {
            c.cache.ifile_insert(lb, m.ptr);
        }
        return Ok(true);
    }
    Ok(false)
}

pub(super) fn init_record<L: LockBackend>(c: &mut Ctx<'_, L>, ino: u64) -> Result<u32, FsError> {
    let ipb = c.geo.inodes_per_block();
    let lb = ino / ipb;
    if lb > 0 && !ifile_is_mapped(c, lb)? {
        // New inode file blocks: zero the required block `lb`, speculatively
        // preallocate neighbours while metadata space in `system` permits
        // (§7.5), then build the record without reading stale bytes.
        let region_end = (ino / u64::from(tess_format::inomap::INOS_PER_REGION) + 1)
            * u64::from(tess_format::inomap::INOS_PER_REGION);
        let spec_grow = (c.pool0_meta_free_estimate() / 512).clamp(1, IFILE_GROW);
        let last = (lb + spec_grow).min(region_end.div_ceil(ipb));
        let end = grow_inode_file(c, lb, last)?;
        let mut f = c.inode(sysino::INODE_FILE)?;
        f.size = f.size.max(end * c.geo.block_size() as u64);
        c.put_inode(sysino::INODE_FILE, &f)?;
        let (loc, _) = c.inode_loc(ino)?;
        c.lock(c.rec_key(ino), Mode::Xw, loc)?;
        c.tx.create(loc, c.geo.sub_size() as usize, BlockType::Inode as u16);
        return Ok(1);
    }
    c.rec_for_change(ino)?;
    prefetch_recs(c, ino)?;
    let rec = c.rec(ino)?;
    // Never used, or garbage in a slot that was never initialized: no
    // record.
    let old = inode::read_record(rec, ino).ok().flatten();
    let gen_ = old
        .as_ref()
        .map_or(1, |o| o.generation.wrapping_add(1).max(1));
    // The new inode starts from a free record with an empty tail (§7.5):
    // its creator writes the fixed part and, for its kind, inline data or
    // a target, and block pointers left in the tail would be taken for the
    // new file's. Freeing an inode leaves its record so; one that is not
    // is a record this node should not have: a copy of the unit older
    // than the free, or what the block held before it was the inode
    // file's. The inode map says the inode is free: its record is made so
    // (there is no usage of it to take back) and the inode is reported.
    let in_use = old.as_ref().is_some_and(|o| !o.is_free());
    if in_use || inode::tail(rec)?.iter().any(|b| *b != 0) {
        let rec = c.rec_mut(ino)?;
        inode::tail_mut(rec)?.fill(0);
        if let Some(mut o) = old {
            o.mode = 0;
            o.nlink = 0;
            o.size = 0;
            o.nsub = 0;
            o.levels = 0;
            o.flags = 0;
            o.xattr_len = 0;
            inode::write_record(rec, ino, &o)?;
            c.tx.x().stale_recs.push(ino);
        }
    }
    Ok(gen_)
}

/// Allocate an inode and prepare its record, falling back to the inode
/// segment manager (`alloc_ino_in_mapped`) if expanding `INODE_FILE` for an
/// unmapped inode runs out of metadata blocks (§10.1).
#[inline(never)]
pub(super) fn alloc_and_init_inode<L: LockBackend>(
    c: &mut Ctx<'_, L>,
    for_slot: Option<u16>,
) -> Result<(u64, u32), FsError> {
    if c.pool0_meta_low() {
        c.alloc.with_mgr_mut(|m| m.ifile_checked_lbs.clear());
        if let Some(ino) = c.alloc_ino_in_mapped(for_slot)? {
            let gen_ = init_record(c, ino)?;
            return Ok((ino, gen_));
        }
    }
    let (r, a, exp, ino, hint) = c.find_free_ino(for_slot)?;
    let lb = ino / c.geo.inodes_per_block();
    // Fast path: `INODE_FILE` block `lb` is already mapped, so `init_record`
    // cannot allocate metadata blocks or fail with `NoSpace`; skip `savepoint()`.
    if lb == 0 || (c.view.is_none() && c.cache.ifile_contains(lb)) || ifile_is_mapped(c, lb)? {
        c.claim_ino(r, &a, &exp, ino, hint)?;
        let gen_ = init_record(c, ino)?;
        return Ok((ino, gen_));
    }
    let check_needed = c.locks.is_enabled()
        && c.alloc
            .with_mgr(|m| m.view.is_some() && !m.ifile_checked_lbs.contains(&lb))
        && !c.pool0_meta_low();
    if check_needed {
        c.alloc.with_mgr_mut(|m| {
            if m.ifile_checked_lbs.len() >= 128 {
                m.ifile_checked_lbs.clear();
            }
            m.ifile_checked_lbs.insert(lb);
        });
        return Err(FsError::NeedAlloc);
    }
    let sp = c.savepoint();
    c.claim_ino(r, &a, &exp, ino, hint)?;
    match init_record(c, ino) {
        Ok(gen_) => Ok((ino, gen_)),
        Err(FsError::NoSpace) => {
            c.rollback(sp);
            let mapped = c.alloc_ino_in_mapped(for_slot)?.ok_or(FsError::NoSpace)?;
            let gen_ = init_record(c, mapped)?;
            Ok((mapped, gen_))
        }
        Err(e) => Err(e),
    }
}

/// Create `name` in `dir` (the body of [`Fs::create`], shared with a
#[inline(never)]
fn apply_create_placement<L: LockBackend>(
    c: &mut Ctx<'_, L>,
    ino: u64,
    copies: Option<u8>,
    fast_blocks: u32,
) -> Result<(), FsError> {
    let mut d = c.inode(ino)?;
    if let Some(k) = copies {
        d.repl_data = k.clamp(1, c.geo.max_repl_data.max(1));
    }
    if fast_blocks > 0 {
        d.fast_tier_blocks = fast_blocks;
    }
    c.put_inode(ino, &d)
}

/// Probe all independent cold metadata blocks needed by `create_in` in one
/// pass so a cold-cache `create` fetches them in parallel instead of failing
/// one `Need` round per block (§9.5, C5).
#[inline(never)]
fn prefetch_cold_create<L: LockBackend>(
    c: &mut Ctx<'_, L>,
    dir: u64,
    name: &[u8],
    n: NewInode,
) -> Result<(), FsError> {
    let mut need = false;
    let ifile_ok = match c.inode(sysino::INODE_FILE) {
        Ok(_) => true,
        Err(FsError::Need) => {
            need = true;
            false
        }
        Err(_) => false,
    };
    let ino_alloc_ok = match c.inode(sysino::INO_ALLOC) {
        Ok(_) => true,
        Err(FsError::Need) => {
            need = true;
            false
        }
        Err(_) => false,
    };
    let mut quota_inodes_ok = true;
    for qino in [
        sysino::QUOTA_USER,
        sysino::QUOTA_GROUP,
        sysino::QUOTA_FILESET,
    ] {
        if matches!(c.inode(qino), Err(FsError::Need)) {
            need = true;
            quota_inodes_ok = false;
        }
    }
    let pos = n.for_slot.map_or(c.alloc.node_pos, u32::from);
    let reg = pos % c.geo.n_ino_regions.max(1);
    let mut fileset = 0u32;
    if ifile_ok {
        match c.inode(dir) {
            Ok(pd) => {
                fileset = pd.fileset;
                if matches!(c.dir_lookup(dir, name), Err(FsError::Need)) {
                    need = true;
                }
            }
            Err(FsError::Need) => need = true,
            Err(_) => {}
        }
        // Warm the candidate inode-file block (next free cursor) in the same
        // round as `dir` so `init_record` hits cache immediately.
        let (_, hint) = c.ino_cursor(reg);
        if matches!(prefetch_recs(c, hint), Err(FsError::Need)) {
            need = true;
        }
    }
    if ino_alloc_ok {
        match c.bmap(sysino::INO_ALLOC, u64::from(reg), Create::No) {
            Ok(Some(m)) => {
                let g = c.inode(sysino::INO_ALLOC).map_or(0, |d| d.generation);
                let exp = c.expect(
                    tess_format::block::BlockType::InoAlloc,
                    sysino::INO_ALLOC,
                    g,
                    u64::from(reg),
                );
                let (base, hint) = c.ino_cursor(reg);
                let cand = match c.block(&m.ptr, &exp) {
                    Ok(pl) => tess_format::inomap::InoMapRef::open(pl)
                        .ok()
                        .and_then(|map| map.find_free(hint).or_else(|| map.find_free(base))),
                    Err(FsError::Need) => {
                        need = true;
                        None
                    }
                    Err(_) => None,
                };
                if let Some(ino) = cand
                    && ifile_ok
                    && matches!(prefetch_recs(c, ino), Err(FsError::Need))
                {
                    need = true;
                }
            }
            Err(FsError::Need) => need = true,
            _ => {}
        }
    }
    if quota_inodes_ok
        && matches!(
            c.prefetch_quota([n.uid, n.gid, fileset]),
            Err(FsError::Need)
        )
    {
        need = true;
    }
    if need {
        return Err(FsError::Need);
    }
    Ok(())
}

#[inline(never)]
fn create_init_child<L: LockBackend>(
    c: &mut Ctx<'_, L>,
    dir: u64,
    name: &[u8],
    n: NewInode,
    now: Ts,
    pool: u16,
) -> Result<(u64, u32, u32), FsError> {
    let r = create_init_child_inner(c, dir, name, n, now, pool);
    if matches!(r, Err(FsError::Need)) {
        // Cold cache miss: probe all remaining independent blocks in parallel
        // so the caller fetches them in one round (§9.5, C5).
        let _ = prefetch_cold_create(c, dir, name, n);
    }
    r
}

#[inline(never)]
fn create_init_child_inner<L: LockBackend>(
    c: &mut Ctx<'_, L>,
    dir: u64,
    name: &[u8],
    n: NewInode,
    now: Ts,
    pool: u16,
) -> Result<(u64, u32, u32), FsError> {
    let NewInode {
        mode: mode_,
        uid,
        gid,
        rdev,
        for_slot,
    } = n;
    let (fileset, mut parent_nlink) = {
        let pd = c.dir_inode(dir)?;
        (pd.fileset, pd.nlink)
    };
    if c.dir_lookup(dir, name)?.is_some() {
        return Err(FsError::Exist);
    }
    let (ino, generation) = alloc_and_init_inode(c, for_slot)?;
    let is_dir = mode_ & mode::S_IFMT == mode::S_IFDIR;
    let inline = c.has_subblocks && mode_ & mode::S_IFMT == mode::S_IFREG;
    let d = DiskInode {
        mode: mode_,
        nlink: if is_dir { 2 } else { 1 },
        uid,
        gid,
        rdev,
        atime: now,
        mtime: now,
        ctime: now,
        btime: now,
        generation,
        // New files get the file system's default (§12.1).
        repl_data: c.geo.repl_data,
        repl_meta: 1,
        parent_hint: dir,
        pool,
        fileset,
        flags: if is_dir {
            inode::iflags::DIR_HASHED
        } else if inline {
            inode::iflags::INLINE_DATA
        } else {
            0
        },
        ..DiskInode::default()
    };
    c.put_inode(ino, &d)?;
    if inline {
        let rec = c.rec_mut(ino)?;
        inode::tail_mut(rec)?.fill(0);
        inode::reseal_record(rec)?;
    }
    if is_dir {
        c.dir_init(ino)?;
        parent_nlink += 1;
    }
    Ok((ino, generation, parent_nlink))
}

#[inline(never)]
fn create_finish<L: LockBackend>(
    c: &mut Ctx<'_, L>,
    dir: u64,
    ino: u64,
    parent_nlink: u32,
    now: Ts,
) -> Result<Attr, FsError> {
    // `dir_insert` may have changed the parent (depth, nsub).
    {
        let mut p2 = c.inode(dir)?;
        p2.nlink = parent_nlink;
        p2.mtime = now;
        p2.ctime = super::mono_ctime(p2.ctime, now);
        p2.change_count += 1;
        c.put_inode(dir, &p2)?;
    }
    let d = c.inode(ino)?;
    Ok(attr(ino, &d, c.geo))
}

/// rename that leaves a whiteout).
#[inline(never)]
pub(super) fn create_in<L: LockBackend>(
    c: &mut Ctx<'_, L>,
    dir: u64,
    name: &[u8],
    n: NewInode,
    now: Ts,
    pool: u16,
) -> Result<Attr, FsError> {
    let mode_ = n.mode;
    let (ino, generation, parent_nlink) = create_init_child(c, dir, name, n, now, pool)?;
    c.dir_insert(dir, name, ino, generation, ftype_of(mode_))?;
    create_finish(c, dir, ino, parent_nlink, now)
}

/// Blocks to copy `(logical, from, to)` and where to continue (`None`:
/// done), from [`Fs::move_alloc`].
pub type MoveBatch = (Vec<MoveItem>, Option<u64>);

/// One copy to make for a move (§18.2): copy `len` bytes from `from` to `to`,
/// then [`Fs::move_switch`] puts `to` in copy `slot` of block `logical` as
/// `how` says ([`move_how`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MoveItem {
    pub logical: u64,
    pub slot: u8,
    pub how: u8,
    pub len: u32,
    pub from: Loc,
    pub to: Loc,
}

/// [`MoveItem::how`].
pub mod move_how {
    /// Copy `slot` (now at `from`) moves to `to`; `from` is freed.
    pub const REPLACE: u8 = 0;
    /// A new copy in the empty `slot`; `from` is another copy.
    pub const ADD: u8 = 1;
    /// Copy `slot` at `to` is rewritten from another copy at `from` (a
    /// disk that was down and missed writes, §12.7); nothing changes in
    /// the block map.
    pub const REWRITE: u8 = 2;
    /// The block's only good copy was on a disk that is down and being
    /// removed (`tess fs remove-disk --force`, GPFS `mmdeldisk -p`): it
    /// is lost and becomes a hole; nothing to copy.
    pub const LOST: u8 = 3;
}

/// Which data blocks a move wants elsewhere (§17.3, §18.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveSel {
    /// Pool migration: every block outside the pool.
    Pool(u16),
    /// Emptying a disk: every block on it, to the other disks of its pool.
    OffDisk(u32),
    /// Restripe: block `l` of inode `ino` belongs on disk
    /// `disks[(ino + l) % n]` of the `Ready` data disks of its pool (its
    /// first copy).
    Stripe,
    /// Replication (§12.1): every block gets the file's number of copies
    /// (`Replicate(0)`, `tess fs restripe --replicate`), or the file gets
    /// `n` copies first (`Replicate(n)`, `tess fs set-copies`, GPFS
    /// `mmrestripefs -R`), on disks of different failure groups.
    Replicate(u8),
    /// Repair of a disk that was down (§12.7): its stale copies (they
    /// missed writes) are rewritten from a fresh copy, and blocks written
    /// meanwhile get the copies they lack.
    Repair(u32),
    /// The same, rewriting every copy on the disk: after a node failed
    /// while the disk was down, writes it made may have missed the disk
    /// without being marked yet (GPFS: a full `mmchdisk start` scan).
    RepairAll(u32),
}

impl MoveSel {
    /// The disk being repaired (0: none) and whether every copy on it is
    /// rewritten.
    fn repair(self) -> (u32, bool) {
        match self {
            Self::Repair(d) => (d, false),
            Self::RepairAll(d) => (d, true),
            _ => (0, false),
        }
    }
}

enum Target {
    Any(Use),
    Disk(Use, u32),
}

impl MoveSel {
    /// Where copy `slot` of block `l` of `ino`, now on `disk`, should go;
    /// `None`: stays. Only the first copy is restriped.
    #[allow(clippy::too_many_arguments)]
    fn target(
        self,
        geo: &Geometry,
        down: &alloc::collections::BTreeSet<u32>,
        ino: u64,
        l: u64,
        slot: usize,
        disk: u32,
        fast_blocks: u32,
    ) -> Result<Option<Target>, FsError> {
        let here = geo.disk(disk)?;
        Ok(match self {
            Self::Pool(p) => {
                let want = if fast_blocks > 0
                    && l < u64::from(fast_blocks)
                    && let Some(ft) = geo.fast_tier_pool()
                    && geo
                        .disks
                        .iter()
                        .any(|x| x.takes(Use::Data(ft)) && !down.contains(&x.index))
                {
                    ft
                } else {
                    p
                };
                (here.pool != want).then_some(Target::Any(Use::Data(want)))
            }
            Self::OffDisk(d) => (disk == d).then_some(Target::Any(Use::Data(here.pool))),
            Self::Stripe if slot == 0 => {
                let u = Use::Data(here.pool);
                let disks: Vec<u32> = geo
                    .disks
                    .iter()
                    .filter(|x| x.takes(u))
                    .map(|x| x.index)
                    .collect();
                if disks.is_empty() {
                    return Ok(None);
                }
                let want = *disks
                    .get(((ino.wrapping_add(l)) % disks.len() as u64) as usize)
                    .ok_or(FsError::Corrupt)?;
                (want != disk).then_some(Target::Disk(u, want))
            }
            Self::Stripe | Self::Replicate(_) | Self::Repair(_) | Self::RepairAll(_) => None,
        })
    }
}

impl<L: LockBackend> Ctx<'_, L> {
    /// The copies block `l` of `ino` (pointer `p`) needs for `sel`, into
    /// `out`: moves of copies, added copies (up to `want`), rewrites of
    /// copies a down disk missed. Unwritten blocks change at once.
    fn has_block_outside_pool(
        &mut self,
        ino: u64,
        limit_logical: u64,
        pool: u16,
    ) -> Result<bool, FsError> {
        let mut b = 0u64;
        while b < limit_logical {
            let Some((l, p)) = self.next_mapped_ptr(ino, b)? else {
                break;
            };
            if l >= limit_logical {
                break;
            }
            for (_, a) in p.replicas() {
                if self.geo.disk(a.disk)?.pool != pool {
                    return Ok(true);
                }
            }
            b = l + 1;
        }
        Ok(false)
    }

    #[allow(clippy::too_many_arguments)]
    fn move_copies(
        &mut self,
        ino: u64,
        file_size: u64,
        is_last_mapped: bool,
        l: u64,
        p: &tess_format::addr::BlockPtr,
        sel: MoveSel,
        want: u8,
        fast_blocks: u32,
        out: &mut Vec<MoveItem>,
    ) -> Result<(), FsError> {
        let uw = p.flags & tess_format::addr::ptr_flags::UNWRITTEN != 0;
        let bs = self.geo.data_block_size();
        let sub = self.geo.sub_size();
        let mut target_nsub = p.nsub;
        if self.has_subblocks
            && !uw
            && is_last_mapped
            && matches!(sel, MoveSel::Stripe | MoveSel::Pool(_))
            && file_size > l.saturating_mul(bs)
            && file_size < (l + 1).saturating_mul(bs)
        {
            let tight = self.tail_want_nsub(file_size - l * bs);
            if tight < p.nsub {
                target_nsub = tight;
            }
        }
        let shrinking = target_nsub < p.nsub;
        let copy_len = u32::from(target_nsub) * (sub as u32);
        let copies: Vec<(usize, tess_format::addr::DiskAddr)> =
            p.replicas().map(|(i, a)| (i, *a)).collect();
        let (skip, full) = sel.repair();
        // A copy to read from: fresh, on a disk that is up and not being
        // repaired (any copy not on that disk if none is).
        let down = self.alloc.down_snapshot();
        let src = |skip: u32| {
            copies
                .iter()
                .find(|(i, a)| a.disk != skip && !p.is_stale(*i) && !down.contains(&a.disk))
                .or_else(|| {
                    copies
                        .iter()
                        .find(|(i, a)| a.disk != skip && !p.is_stale(*i))
                })
                .map(|(_, a)| *a)
        };
        // A disk being repaired: its stale copies (or all, `full`) are
        // rewritten from a fresh one; blocks written meanwhile may lack
        // copies (added below).
        if skip != 0 && !uw {
            for (i, a) in &copies {
                if a.disk == skip
                    && (full || p.is_stale(*i))
                    && let Some(f) = src(skip)
                {
                    out.push(MoveItem {
                        logical: l,
                        slot: *i as u8,
                        how: move_how::REWRITE,
                        len: copy_len,
                        from: self.loc(f)?,
                        to: self.loc(*a)?,
                    });
                }
            }
        }
        let mut np = *p;
        let mut changed = false;
        // Emptying a disk that is down (lost): copies are made from the
        // others; a block with no other good copy is lost.
        if let MoveSel::OffDisk(dd) = sel
            && down.contains(&dd)
            && !uw
            && copies.iter().any(|(_, a)| a.disk == dd)
            && src(dd).is_none()
        {
            let a = copies.iter().find(|(_, a)| a.disk == dd).map(|(_, a)| *a);
            let at = self.loc(a.ok_or(FsError::Corrupt)?)?;
            out.push(MoveItem {
                logical: l,
                slot: 0,
                how: move_how::LOST,
                len: copy_len,
                from: at,
                to: at,
            });
            return Ok(());
        }
        for (i, a) in &copies {
            let t_opt = sel.target(self.geo, &down, ino, l, *i, a.disk, fast_blocks)?;
            let t = match t_opt {
                Some(t) => t,
                None if shrinking => {
                    let here_pool = self.geo.disk(a.disk)?.pool;
                    let want_pool = match sel {
                        MoveSel::Pool(pm) => pm,
                        _ => here_pool,
                    };
                    if *i == 0 && matches!(sel, MoveSel::Stripe) {
                        Target::Disk(Use::Data(want_pool), a.disk)
                    } else {
                        Target::Any(Use::Data(want_pool))
                    }
                }
                None => continue,
            };
            // Not into a failure group another copy is in.
            let fgs: Vec<u32> = copies
                .iter()
                .filter(|(j, _)| j != i)
                .filter_map(|(_, x)| self.geo.disk(x.disk).ok().map(|d| d.fg))
                .collect();
            let to = match t {
                // Never two copies in one failure group (§12.2): the
                // stripe's disk is in another copy's, the block stays.
                Target::Disk(u, disk) if fgs.contains(&self.geo.disk(disk)?.fg) => {
                    if shrinking {
                        self.alloc_sub_avoiding(u, &fgs, target_nsub, false)?
                    } else {
                        continue;
                    }
                }
                Target::Disk(u, disk) => self.alloc_sub_on_rec(u, disk, target_nsub, false)?,
                Target::Any(u) => match (sel, u) {
                    (MoveSel::Pool(p_main), Use::Data(want_p)) if want_p != p_main => {
                        match self.alloc_sub_avoiding(u, &fgs, target_nsub, false) {
                            Ok(addr) => addr,
                            Err(FsError::NoSpace) => {
                                let mut d2 = self.inode(ino)?;
                                if d2.flags & inode::iflags::ILL_PLACED == 0 {
                                    d2.flags |= inode::iflags::ILL_PLACED;
                                    self.put_inode(ino, &d2)?;
                                }
                                if self.geo.disk(a.disk)?.pool == p_main && !shrinking {
                                    continue;
                                }
                                self.alloc_sub_avoiding(
                                    Use::Data(p_main),
                                    &fgs,
                                    target_nsub,
                                    false,
                                )?
                            }
                            Err(e) => return Err(e),
                        }
                    }
                    _ => self.alloc_sub_avoiding(u, &fgs, target_nsub, false)?,
                },
            };
            if uw {
                if let Some(s) = np.addr.get_mut(*i) {
                    *s = to;
                }
                self.free_subblocks(*a, p.nsub)?;
                changed = true;
            } else {
                // A stale copy, or one on a disk that is down, moves with
                // the data of a fresh one.
                let from = if p.is_stale(*i) || down.contains(&a.disk) {
                    src(a.disk).unwrap_or(*a)
                } else {
                    *a
                };
                out.push(MoveItem {
                    logical: l,
                    slot: *i as u8,
                    how: move_how::REPLACE,
                    len: copy_len,
                    from: self.loc(from)?,
                    to: self.loc(to)?,
                });
            }
        }
        if matches!(
            sel,
            MoveSel::Replicate(_) | MoveSel::Repair(_) | MoveSel::RepairAll(_)
        ) {
            let have = copies.len();
            let pool = self.geo.disk(p.addr[0].disk)?.pool;
            for _ in have..usize::from(want) {
                let Some(slot) = np.addr.iter().position(|a| a.is_null()) else {
                    break;
                };
                let fgs: Vec<u32> = np
                    .replicas()
                    .filter_map(|(_, x)| self.geo.disk(x.disk).ok().map(|d| d.fg))
                    .collect();
                let to =
                    match self.alloc_sub_avoiding(Use::Data(pool), &fgs, target_nsub, skip != 0) {
                        Ok(a) => a,
                        // No other failure group has room: fewer copies.
                        Err(FsError::NoSpace) => break,
                        Err(e) => return Err(e),
                    };
                if let Some(s) = np.addr.get_mut(slot) {
                    *s = to;
                }
                if uw {
                    changed = true;
                } else {
                    out.push(MoveItem {
                        logical: l,
                        slot: slot as u8,
                        how: move_how::ADD,
                        len: copy_len,
                        from: self.loc(src(skip).ok_or(FsError::Corrupt)?)?,
                        to: self.loc(to)?,
                    });
                    // Reserved here; the switch puts it in.
                    if let Some(s) = np.addr.get_mut(slot) {
                        *s = to;
                    }
                }
            }
            // Fewer copies wanted (not by a repair): stale copies go
            // first, then the last ones.
            let keep = usize::from(want.max(1));
            let mut n = if skip != 0 { 0 } else { np.replicas().count() };
            let order: Vec<usize> = (0..tess_format::MAX_REPL)
                .rev()
                .filter(|i| np.is_stale(*i))
                .chain(
                    (0..tess_format::MAX_REPL)
                        .rev()
                        .filter(|i| !np.is_stale(*i)),
                )
                .collect();
            for slot in order {
                if n <= keep {
                    break;
                }
                // Never the last fresh copy.
                let fresh_left = np
                    .replicas()
                    .filter(|(i, _)| *i != slot && !np.is_stale(*i))
                    .count();
                if !np.is_stale(slot) && fresh_left == 0 {
                    continue;
                }
                if let Some(s) = np.addr.get_mut(slot)
                    && !s.is_null()
                {
                    let a = *s;
                    *s = tess_format::addr::DiskAddr::NULL;
                    np.flags &= !(1u16 << slot);
                    self.release_sub(ino, a, p.nsub, p.birth_epoch())?;
                    changed = true;
                    n -= 1;
                }
            }
        }
        if changed {
            let fin = {
                let mut x = np;
                // Copies only reserved for the switch stay out until then.
                for m in out
                    .iter()
                    .filter(|m| m.logical == l && m.how == move_how::ADD)
                {
                    if let Some(s) = x.addr.get_mut(usize::from(m.slot)) {
                        *s = tess_format::addr::DiskAddr::NULL;
                    }
                }
                x
            };
            self.remap(ino, l, |_| Ok(fin))?;
        }
        Ok(())
    }

    /// A block for `u` on a disk of a failure group not in `fgs` (`rec`:
    /// also on a disk being repaired).
    pub(crate) fn alloc_avoiding(
        &mut self,
        u: Use,
        fgs: &[u32],
        rec: bool,
    ) -> Result<tess_format::addr::DiskAddr, FsError> {
        let s = self.geo.subs_per_block() as u16;
        self.alloc_sub_avoiding(u, fgs, s, rec)
    }

    /// `nsub` contiguous subblocks for `u` on a disk of a failure group not in
    /// `fgs` (`rec`: also on a disk being repaired).
    pub(crate) fn alloc_sub_avoiding(
        &mut self,
        u: Use,
        fgs: &[u32],
        nsub: u16,
        rec: bool,
    ) -> Result<tess_format::addr::DiskAddr, FsError> {
        let cand: Vec<u32> = self
            .geo
            .disks
            .iter()
            .filter(|d| d.takes(u) && !fgs.contains(&d.fg))
            .map(|d| d.index)
            .collect();
        for d in cand {
            match self.alloc_sub_on_rec(u, d, nsub, rec) {
                Ok(a) => return Ok(a),
                Err(FsError::NoSpace | FsError::Inval) => {}
                Err(e) => return Err(e),
            }
        }
        Err(FsError::NoSpace)
    }

    /// Snapshot-aware `move_alloc` for `MoveSel::OffDisk(victim)` (§18.3):
    /// walks `ino`'s entire version chain (live + all snapshot shadow records,
    /// including snapshot-only regular files), deduplicating shared physical
    /// data blocks on `victim` so each unique block is allocated and copied once.
    #[inline(never)]
    pub(crate) fn move_alloc_snap_off(
        &mut self,
        ino: u64,
        first: u64,
        max: usize,
        victim: u32,
    ) -> Result<MoveBatch, FsError> {
        let mut versions: Vec<(Option<u16>, inode::DiskInode)> = Vec::new();
        match self.inode(ino) {
            Ok(d) if d.mode & mode::S_IFMT == mode::S_IFREG => versions.push((None, d)),
            Ok(_) | Err(FsError::Stale) => {}
            Err(e) => return Err(e),
        }
        for (slot, d) in self.shadow_slots_for(ino)? {
            if d.mode & mode::S_IFMT == mode::S_IFREG {
                versions.push((Some(slot), d));
            }
        }
        if versions.is_empty() {
            return Ok((Vec::new(), None));
        }
        let win_to = first.saturating_add(2048);
        let sub = self.geo.sub_size() as u32;
        let down = self.alloc.down_snapshot();
        let mut win_next: Option<u64> = None;
        let mut seen: alloc::collections::BTreeSet<tess_format::addr::DiskAddr> =
            alloc::collections::BTreeSet::new();
        let mut out: Vec<MoveItem> = Vec::new();
        let mut uw_remap: alloc::collections::BTreeMap<
            tess_format::addr::DiskAddr,
            Option<tess_format::addr::DiskAddr>,
        > = alloc::collections::BTreeMap::new();
        let mut uw_free: alloc::collections::BTreeMap<tess_format::addr::DiskAddr, u16> =
            alloc::collections::BTreeMap::new();

        // Collect all (logical -> ptrs) across every S_IFREG version in [first, win_to)
        // in sorted order without pulling in driftsort (kernel stack frame limit).
        let mut by_logical: alloc::collections::BTreeMap<u64, Vec<tess_format::addr::BlockPtr>> =
            alloc::collections::BTreeMap::new();
        for &(snap_slot, ref d) in &versions {
            let (ptrs, nx) = self.replica_ptrs_version(ino, snap_slot, d, false, first, win_to)?;
            if let Some(nx) = nx {
                win_next = Some(win_next.map_or(nx, |c| c.min(nx)));
            }
            for (l, p) in ptrs {
                by_logical.entry(l).or_default().push(p);
            }
        }

        for (l, ptrs) in by_logical {
            for p in ptrs {
                let uw = p.flags & tess_format::addr::ptr_flags::UNWRITTEN != 0;
                let copies: Vec<(usize, tess_format::addr::DiskAddr)> =
                    p.replicas().map(|(i, a)| (i, *a)).collect();
                for &(slot, a) in &copies {
                    if a.disk != victim || seen.contains(&a) {
                        continue;
                    }
                    let fgs: Vec<u32> = copies
                        .iter()
                        .filter(|(j, _)| *j != slot)
                        .filter_map(|(_, x)| self.geo.disk(x.disk).ok().map(|d| d.fg))
                        .collect();
                    let here_pool = self.geo.disk(a.disk)?.pool;
                    if uw {
                        let to =
                            self.alloc_sub_avoiding(Use::Data(here_pool), &fgs, p.nsub, false)?;
                        seen.insert(a);
                        for &(snap_slot, ref d) in &versions {
                            let _ = self.remap_in_version(ino, snap_slot, d, l, |cur| {
                                let mut n = *cur;
                                if n.addr.get(slot) == Some(&a) {
                                    if let Some(s) = n.addr.get_mut(slot) {
                                        *s = to;
                                    }
                                    n.flags &= !(1u16 << slot);
                                }
                                Ok(n)
                            })?;
                        }
                        uw_remap.insert(a, Some(to));
                        uw_free.insert(a, p.nsub);
                        continue;
                    }
                    if out.len() >= max {
                        if out.is_empty() {
                            return Err(FsError::Inval);
                        }
                        if !uw_remap.is_empty() {
                            self.dead_patch_map(victim, &uw_remap)?;
                            for (old_a, old_nsub) in uw_free {
                                self.free_subblocks_idempotent(old_a, old_nsub)?;
                            }
                        }
                        return Ok((out, Some(l)));
                    }
                    let src_a = if down.contains(&victim) {
                        copies
                            .iter()
                            .find(|(j, x)| {
                                x.disk != victim && !p.is_stale(*j) && !down.contains(&x.disk)
                            })
                            .or_else(|| {
                                copies
                                    .iter()
                                    .find(|(j, x)| x.disk != victim && !p.is_stale(*j))
                            })
                            .map(|(_, x)| *x)
                    } else {
                        Some(a)
                    };
                    let Some(src_a) = src_a else {
                        seen.insert(a);
                        let at = self.loc(a)?;
                        out.push(MoveItem {
                            logical: l,
                            slot: slot as u8,
                            how: move_how::LOST,
                            len: u32::from(p.nsub) * sub,
                            from: at,
                            to: at,
                        });
                        continue;
                    };
                    let to = self.alloc_sub_avoiding(Use::Data(here_pool), &fgs, p.nsub, false)?;
                    seen.insert(a);
                    out.push(MoveItem {
                        logical: l,
                        slot: slot as u8,
                        how: move_how::REPLACE,
                        len: u32::from(p.nsub) * sub,
                        from: self.loc(src_a)?,
                        to: self.loc(to)?,
                    });
                }
            }
        }
        if !uw_remap.is_empty() {
            self.dead_patch_map(victim, &uw_remap)?;
            for (old_a, old_nsub) in uw_free {
                self.free_subblocks_idempotent(old_a, old_nsub)?;
            }
        }
        Ok((out, win_next))
    }

    /// Snapshot-aware `move_switch` for `MoveSel::OffDisk(victim)` (§18.3):
    /// atomically updates every matching copy on `victim` across live and all
    /// snapshot shadow records of `ino` (preserving `birth`), patches snapshot
    /// dead lists, and frees old copies on `victim` in the same transaction.
    #[inline(never)]
    pub(crate) fn move_switch_snap_off(
        &mut self,
        ino: u64,
        victim: u32,
        moved: &[MoveItem],
    ) -> Result<(), FsError> {
        if moved.is_empty() {
            return Ok(());
        }
        let mut versions: Vec<(Option<u16>, inode::DiskInode)> = Vec::new();
        match self.inode(ino) {
            Ok(d) if d.mode & mode::S_IFMT == mode::S_IFREG => versions.push((None, d)),
            Ok(_) | Err(FsError::Stale) => {}
            Err(e) => return Err(e),
        }
        for (slot, d) in self.shadow_slots_for(ino)? {
            if d.mode & mode::S_IFMT == mode::S_IFREG {
                versions.push((Some(slot), d));
            }
        }
        let down = self.alloc.down_snapshot();
        let mut addr_remap: alloc::collections::BTreeMap<
            tess_format::addr::DiskAddr,
            Option<tess_format::addr::DiskAddr>,
        > = alloc::collections::BTreeMap::new();
        let mut to_free: alloc::collections::BTreeMap<tess_format::addr::DiskAddr, u16> =
            alloc::collections::BTreeMap::new();

        for m in moved {
            if m.how == move_how::LOST {
                continue;
            }
            let from_a = self.geo.addr_of(m.from.disk, m.from.off)?;
            let to_a = self.geo.addr_of(m.to.disk, m.to.off)?;
            let slot = usize::from(m.slot);
            let bit = 1u16 << slot;
            for &(snap_slot, ref d) in &versions {
                let _ = self.remap_in_version(ino, snap_slot, d, m.logical, |p| {
                    let mut n = *p;
                    let Some(s) = n.addr.get_mut(slot) else {
                        return Ok(*p);
                    };
                    let matches_victim = s.disk == victim
                        && (*s == from_a || p.is_stale(slot) || down.contains(&victim));
                    if matches_victim {
                        let old_a = *s;
                        *s = to_a;
                        n.flags &= !bit;
                        addr_remap.insert(old_a, Some(to_a));
                        to_free.insert(old_a, p.nsub);
                    }
                    Ok(n)
                })?;
            }
        }
        if !addr_remap.is_empty() {
            self.dead_patch_map(victim, &addr_remap)?;
            for (old_a, old_nsub) in to_free {
                self.free_subblocks_idempotent(old_a, old_nsub)?;
            }
        }
        Ok(())
    }
}

/// The barrier token (§16.1, §18.2): see [`crate::tok::TOK_META`].
pub fn barrier_key() -> TokenKey {
    TokenKey::FsGlobal {
        what: crate::tok::TOK_META,
    }
}

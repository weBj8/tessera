//! Metadata block cache and transactions (§11.2).
//!
//! The core never performs I/O. Every metadata *unit* (a whole metadata
//! block, or one inode record) is addressed by a [`Loc`] and stored across
//! [`CACHE_BUCKETS`] (64) mutex-protected hash buckets in [`Cache`], each
//! unit carrying a monotonic generation counter (`gen`). A miss records the
//! read in the caller's [`super::OpCtx`] (or cache `wanted` for exclusive
//! paths) and fails the operation with [`FsError::Need`]; the embedder
//! performs the queued reads, feeds the bytes back with [`Cache::fill_sharded`]
//! and re-runs the operation from the start.
//!
//! Every operation runs in a private [`Tx`] overlay that snapshots read
//! units (and their generations) under single-bucket locks, then validates
//! every read generation and token state and applies dirty updates atomically
//! under strictly ascending bucket locks (`Tx::commit_concurrent`).

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use tess_proto::types::{Mode, TokenKey};

use crate::sync::{CellLock, CoreMutex, CoreRwLock, LockBackend, MAX_NESTED_LOCKS, lock_class};
use crate::tok::{NUM_LOCAL_TOK_BUCKETS, local_tok_bucket};

use super::FsError;
use super::opctx::OpCtx;

/// Number of hash buckets in the sharded metadata cache (§11.2).
pub const CACHE_BUCKETS: usize = 64;

/// Number of shards in [`QuotaPending`] (§11.2, §16.3).
pub const QUOTA_SHARDS: usize = 16;

/// Hash bucket index (`0..64`) for metadata unit location `loc` (§11.2).
#[inline]
pub fn cache_bucket_of(loc: Loc) -> usize {
    let mut h = u64::from(loc.disk).wrapping_mul(0x9e37_79b9_7f4a_7c15)
        ^ (loc.off >> 10).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 30;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    ((h ^ (h >> 27)) as usize) & (CACHE_BUCKETS - 1)
}

/// Shard index (`0..16`) for quota key `(kind, id)`.
#[inline]
pub fn quota_shard_of(kind: u8, id: u32) -> usize {
    let h = (u64::from(kind).wrapping_mul(0x9e37_79b9_7f4a_7c15))
        ^ (u64::from(id).wrapping_mul(0xbf58_476d_1ce4_e5b9));
    ((h ^ (h >> 32)) as usize) & (QUOTA_SHARDS - 1)
}

/// Units being read without the mount lock (§8.1, [`Cache::rd_begin`]).
#[derive(Debug, Default)]
struct RdState {
    /// How many reads of each unit are running, and when it last changed
    /// while they ran (`seq` time). A read that ends after a change of
    /// its unit is not installed: what it read may be older.
    units: BTreeMap<Loc, (u32, u64)>,
    /// Clock: every read start and every change counts one.
    seq: u64,
    /// When every running read last became stale (the cache dropped).
    all: u64,
}

/// Absolute location of a unit: disk index and byte offset on the NSD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Loc {
    pub disk: u32,
    pub off: u64,
}

impl Loc {
    /// No location (disk 0).
    pub const NONE: Self = Self { disk: 0, off: 0 };

    pub fn new(disk: u32, off: u64) -> Self {
        Self { disk, off }
    }

    pub fn is_none(&self) -> bool {
        self.disk == 0
    }
}

/// The other copies of a location (§12): up to two, [`Loc::NONE`] for
/// none. A block's copies are on disks of different failure groups, each
/// at its own offset; a unit inside a block has the same offset within
/// each copy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Alts(pub [Loc; 2]);

impl Default for Loc {
    fn default() -> Self {
        Self::NONE
    }
}

impl Alts {
    pub const NONE: Self = Self([Loc::NONE; 2]);

    pub fn is_none(&self) -> bool {
        self.0.iter().all(Loc::is_none)
    }

    /// The copies that exist.
    pub fn iter(&self) -> impl Iterator<Item = &Loc> {
        self.0.iter().filter(|l| !l.is_none())
    }

    /// The same copies `delta` bytes further on.
    pub fn shifted(&self, delta: u64) -> Self {
        let mut a = *self;
        for l in a.0.iter_mut().filter(|l| !l.is_none()) {
            l.off += delta;
        }
        a
    }
}

#[derive(Debug)]
struct Unit {
    data: Arc<Vec<u8>>,
    /// Clean on-disk image saved when an existing cached unit is first
    /// dirtied, used by the physiological redo log (`UnitPatch`, §8.1) to
    /// emit compact byte-span deltas instead of full 64 KiB block images.
    /// `None` for clean units or freshly created units (`Tx::create`).
    base: Option<Arc<Vec<u8>>>,
    /// Monotonic generation bumped on every mutation/install/eviction of this unit.
    ver: u64,
    dirty: bool,
    /// A metadata block whose CRC was checked since it was read (or that
    /// was written here): later opens skip the CRC.
    verified: bool,
    /// Block type for journal images (`BlockType as u16`).
    kind: u16,
    /// A metadata block changed since its CRC was computed: sealed by
    /// [`Cache::seal_dirty`] before it is written.
    unsealed: bool,
}

/// A metadata block read or written (tracing, `Cache::trace`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaEvent {
    pub what: MetaOp,
    pub loc: Loc,
    pub block_type: u16,
    pub owner: u64,
    pub logical: u64,
    /// Version read, or written over (`Write`).
    pub base: u64,
    /// Version written; for `StaleRead` the newest this node saw.
    pub lsn: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MetaOp {
    Read = 1,
    Write = 2,
    /// A read returned an older version than this node saw before.
    StaleRead = 3,
    /// Journal replay wrote this version.
    Replay = 4,
    /// A metadata token changed: `block_type` its kind (3 inode record,
    /// 4 inode object, 1 the barrier), `owner` its inode, `logical` the
    /// mode now held and `base` the one held before (`Mode`: 0 none, 1
    /// RO, 2 XW).
    Token = 5,
    /// A clean (or uncached) unit was modified: `base` the version it had.
    Dirty = 6,
}

/// A dirty unit handed to the journal writer.
pub struct Dirty<'a> {
    pub loc: Loc,
    /// Its other copies (a metadata block with copies, §12).
    pub alt: Alts,
    pub kind: u16,
    pub data: &'a [u8],
    /// Clean pre-modification snapshot when the unit existed on disk before
    /// being dirtied (`None` for newly allocated/created units).
    pub base: Option<&'a [u8]>,
}

/// A change of this node's quota usage not yet in its ledger record
/// (§16.3): ledger block `lb` at `addr`, record `i`.
#[derive(Clone, Copy, Debug)]
pub struct QDelta {
    pub lb: u64,
    pub addr: tess_format::addr::BlockPtr,
    pub i: usize,
    pub bytes: i64,
    pub inodes: i64,
}

type QuotaShardMap = BTreeMap<(u8, u32), QDelta>;

/// Sharded mutex-protected accumulator for pending quota usage deltas (§11.2, §16.3).
pub struct QuotaPending<L: LockBackend = CellLock> {
    shards: Vec<L::Mutex<QuotaShardMap>>,
    count: AtomicUsize,
}

impl<L: LockBackend> Default for QuotaPending<L> {
    fn default() -> Self {
        Self::new()
    }
}

impl<L: LockBackend> QuotaPending<L> {
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(QUOTA_SHARDS);
        for _ in 0..QUOTA_SHARDS {
            shards.push(L::Mutex::new_in(BTreeMap::new(), lock_class::QUOTA_SHARD));
        }
        Self {
            shards,
            count: AtomicUsize::new(0),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.count.load(Ordering::Acquire) == 0
    }

    pub fn get(&self, key: &(u8, u32)) -> Option<QDelta> {
        let s = self.shards.get(quota_shard_of(key.0, key.1))?;
        s.lock().get(key).copied()
    }

    pub fn remove(&self, key: &(u8, u32)) -> Option<QDelta> {
        let s = self.shards.get(quota_shard_of(key.0, key.1))?;
        let out = s.lock().remove(key);
        if out.is_some() {
            self.count.fetch_sub(1, Ordering::AcqRel);
        }
        out
    }

    pub fn add(&self, key: (u8, u32), d: QDelta) {
        if let Some(shard) = self.shards.get(quota_shard_of(key.0, key.1)) {
            let mut g = shard.lock();
            let existed = g.contains_key(&key);
            let e = g.entry(key).or_insert(QDelta {
                bytes: 0,
                inodes: 0,
                ..d
            });
            e.bytes = e.bytes.wrapping_add(d.bytes);
            e.inodes = e.inodes.wrapping_add(d.inodes);
            if !existed {
                self.count.fetch_add(1, Ordering::AcqRel);
            }
        }
    }

    pub fn clear(&self) {
        for s in &self.shards {
            s.lock().clear();
        }
        self.count.store(0, Ordering::Release);
    }

    pub fn snapshot_all(&self) -> Vec<((u8, u32), QDelta)> {
        let mut out = Vec::new();
        for s in &self.shards {
            let g = s.lock();
            for (&k, &d) in g.iter() {
                out.push((k, d));
            }
        }
        out
    }

    pub fn snapshot_keys(&self) -> Vec<(u8, u32)> {
        let mut out = Vec::new();
        for s in &self.shards {
            let g = s.lock();
            for &k in g.keys() {
                out.push(k);
            }
        }
        out
    }

    pub fn snapshot_kind(&self, k: u8) -> Vec<(u32, QDelta)> {
        let mut out = Vec::new();
        for s in &self.shards {
            let g = s.lock();
            for (&(_, id), &d) in g.range((k, 0)..=(k, u32::MAX)) {
                out.push((id, d));
            }
        }
        out
    }
}

/// Spare unit buffers kept per bucket.
const BUCKET_SPARE_BUFS: usize = 16;
/// Smaller buffers are not worth keeping.
const SPARE_MIN: usize = 512;

/// One hash bucket of the metadata cache (§11.2).
#[derive(Debug, Default)]
pub(crate) struct CacheBucket {
    units: BTreeMap<Loc, Unit>,
    /// The other copies of units of metadata blocks with copies (§12).
    alts: BTreeMap<Loc, Alts>,
    /// Clean units in load order, for eviction.
    fifo: VecDeque<Loc>,
    /// Units of a commit whose home writes are still running.
    pinned: BTreeSet<Loc>,
    /// Locations of dirty units currently in [`Self::units`].
    dirty_locs: BTreeSet<Loc>,
    /// Token covering each unit read under one (§9.1).
    loc_key: BTreeMap<Loc, TokenKey>,
    /// Per-bucket spare buffer pool for lock-free copy-on-write buffer reuse.
    spare: Vec<Vec<u8>>,
    bytes: usize,
    dirty_bytes: usize,
}

impl CacheBucket {
    #[inline]
    fn alts_of(&self, loc: Loc) -> Alts {
        if self.alts.is_empty() {
            return Alts::NONE;
        }
        self.alts.get(&loc).copied().unwrap_or(Alts::NONE)
    }

    fn set_alts(&mut self, loc: Loc, alt: Alts) {
        if alt.is_none() {
            if !self.alts.is_empty() {
                self.alts.remove(&loc);
            }
        } else {
            self.alts.insert(loc, alt);
        }
    }

    fn recycle(&mut self, v: Vec<u8>) {
        if v.capacity() < SPARE_MIN {
            return;
        }
        if self.spare.len() < BUCKET_SPARE_BUFS {
            self.spare.push(v);
            return;
        }
        let small = self
            .spare
            .iter()
            .enumerate()
            .min_by_key(|(_, b)| b.capacity())
            .map(|(i, b)| (i, b.capacity()));
        if let Some((i, cap)) = small
            && cap < v.capacity()
            && let Some(slot) = self.spare.get_mut(i)
        {
            *slot = v;
        }
    }

    fn recycle_arc(&mut self, a: Arc<Vec<u8>>) {
        if let Ok(v) = Arc::try_unwrap(a) {
            self.recycle(v);
        }
    }

    fn take_spare(&mut self, len: usize) -> Vec<u8> {
        let i = self
            .spare
            .iter()
            .enumerate()
            .filter(|(_, v)| v.capacity() >= len && v.capacity() / 2 <= len)
            .min_by_key(|(_, v)| v.capacity())
            .map(|(i, _)| i);
        let mut v = match i {
            Some(i) => self.spare.swap_remove(i),
            None => Vec::with_capacity(len),
        };
        v.clear();
        v
    }
}

/// Cold / miss-path metadata cache state guarded by a dedicated mutex (`CACHE_META`).
#[derive(Debug, Default)]
pub struct CacheMeta {
    /// Block 0 of the inode file with copies added or freed by a metadata
    /// repair, until the descriptor names them (`Fs::desc_names_changed`).
    pub ifile_root: Option<tess_format::addr::BlockPtr>,
    /// Units read again copy by copy after one failed its check (§12.7).
    pub retry: BTreeMap<Loc, (u8, Alts)>,
    /// Copies found bad and rewritten from the good one read after them.
    pub heal: Vec<(Loc, Vec<u8>)>,
    /// Inodes allocated from a record that was not free with an empty
    /// tail (made so, [`Cache::note_stale_rec`]): the embedder logs them.
    pub stale_recs: Vec<u64>,
    /// Reads requested by exclusive-path failed operations: loc → length.
    wanted: BTreeMap<Loc, u32>,
    /// Covering token key for entries in `wanted` (if read under locking).
    wanted_keys: BTreeMap<Loc, TokenKey>,
    /// Reads running without the mount lock ([`Cache::rd_begin`]).
    rd: alloc::boxed::Box<RdState>,
    pub events: Vec<MetaEvent>,
    seen: BTreeMap<Loc, (tess_format::block::Peek, u64)>,
}

/// Why [`Tx::commit_concurrent`] aborted before applying.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitAbort {
    /// Another concurrent transaction modified a unit in this transaction's read set.
    Conflict,
    /// A metadata token required by this transaction was revoked or started revoking.
    NeedTok(TokenKey, Mode),
}

pub struct Cache<L: LockBackend = CellLock> {
    /// Inode file block → disk address, as mapped while this node held
    /// the inode file's token (`InodeObj { ino: INODE_FILE }`).
    ifile: L::RwLock<BTreeMap<u64, tess_format::addr::BlockPtr>>,
    /// Inode allocation map region → `(disk address, INO_ALLOC generation)`,
    /// immutable except under the `FsGlobal` barrier (§9.1).
    inomap: L::RwLock<BTreeMap<u32, (tess_format::addr::BlockPtr, u32)>>,
    /// Quota usage changes of applied operations, sharded by `(kind, id)`.
    pub qpending: QuotaPending<L>,
    /// 64 mutex-protected hash buckets partitioned by [`cache_bucket_of`] (§11.2).
    buckets: Vec<L::Mutex<CacheBucket>>,
    /// 64 mutex-protected reverse tag indices partitioned by `local_tok_bucket(&key)`.
    tags: Vec<L::Mutex<BTreeMap<TokenKey, BTreeSet<Loc>>>>,
    /// Cold/miss-only state (`retry`, `heal`, `wanted`, `rd`, `events`, `seen`, `ifile_root`).
    meta: L::Mutex<CacheMeta>,
    /// Version clock of metadata blocks (`BlockHeader::lsn`, §7.9).
    vclock: AtomicU64,
    /// Monotonic per-unit generation counter for optimistic concurrency validation.
    next_gen: AtomicU64,
    /// Debugging (`Fs::set_trace`).
    trace: AtomicBool,
    /// Eviction rotor across the 64 buckets.
    evict_rotor: AtomicUsize,
    bytes: AtomicUsize,
    dirty_bytes: AtomicUsize,
    cap: AtomicUsize,
    /// True while any bucket holds pinned units of an in-flight commit.
    has_pinned: AtomicBool,
    /// Number of active lockless `rd_begin` units (fast skip when 0).
    rd_running: AtomicUsize,
    /// True once any non-empty replica `Alts` has been stored (fast skip for
    /// single-copy metadata blocks when false).
    has_alts: AtomicBool,
}

/// Insert `val` into a small sorted deduplicated array (capacity `N`).
/// Returns `false` if inserting would exceed `N`.
fn sorted_insert_small<const N: usize>(buf: &mut [usize; N], len: &mut usize, val: usize) -> bool {
    let mut pos = 0;
    while pos < *len {
        let cur = buf.get(pos).copied().unwrap_or(usize::MAX);
        if cur == val {
            return true;
        }
        if cur > val {
            break;
        }
        pos += 1;
    }
    if *len >= N {
        return false;
    }
    let mut i = *len;
    while i > pos {
        if let (Some(prev), Some(slot)) = (buf.get(i - 1).copied(), buf.get_mut(i)) {
            *slot = prev;
        }
        i -= 1;
    }
    if let Some(slot) = buf.get_mut(pos) {
        *slot = val;
    }
    *len += 1;
    true
}

/// Zero-copy read snapshot `(bytes_arc, gen, verified, already_tagged)`.
pub type UnitSnapshot = (Arc<Vec<u8>>, u64, bool, bool);

impl<L: LockBackend> Cache<L> {
    pub fn new(cap: usize) -> Self {
        let mut buckets = Vec::with_capacity(CACHE_BUCKETS);
        for _ in 0..CACHE_BUCKETS {
            buckets.push(L::Mutex::new_in(
                CacheBucket::default(),
                lock_class::CACHE_BUCKET,
            ));
        }
        let mut tags = Vec::with_capacity(NUM_LOCAL_TOK_BUCKETS);
        for _ in 0..NUM_LOCAL_TOK_BUCKETS {
            tags.push(L::Mutex::new_in(BTreeMap::new(), lock_class::CACHE_TAG));
        }
        Self {
            ifile: L::RwLock::new_in(BTreeMap::new(), lock_class::CACHE_META),
            inomap: L::RwLock::new_in(BTreeMap::new(), lock_class::CACHE_META),
            qpending: QuotaPending::new(),
            buckets,
            tags,
            meta: L::Mutex::new_in(CacheMeta::default(), lock_class::CACHE_META),
            vclock: AtomicU64::new(0),
            next_gen: AtomicU64::new(1),
            trace: AtomicBool::new(false),
            evict_rotor: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            dirty_bytes: AtomicUsize::new(0),
            cap: AtomicUsize::new(cap),
            has_pinned: AtomicBool::new(false),
            rd_running: AtomicUsize::new(0),
            has_alts: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn has_alts(&self) -> bool {
        self.has_alts.load(Ordering::Relaxed)
    }

    #[inline]
    fn bump_gen(&self) -> u64 {
        self.next_gen.fetch_add(1, Ordering::AcqRel)
    }

    #[inline]
    fn bucket_lock(&self, loc: Loc) -> Option<&L::Mutex<CacheBucket>> {
        self.buckets.get(cache_bucket_of(loc))
    }

    #[inline]
    fn tag_lock(&self, key: &TokenKey) -> Option<&L::Mutex<BTreeMap<TokenKey, BTreeSet<Loc>>>> {
        self.tags.get(local_tok_bucket(key))
    }

    // ---- Shared &self accessors (ifile, vclock, trace, meta) ----------------

    #[inline]
    pub fn ifile_get(&self, lb: u64) -> Option<tess_format::addr::BlockPtr> {
        self.ifile.read().get(&lb).copied()
    }

    #[inline]
    pub fn ifile_contains(&self, lb: u64) -> bool {
        self.ifile.read().contains_key(&lb)
    }

    #[inline]
    pub fn ifile_insert(&self, lb: u64, ptr: tess_format::addr::BlockPtr) {
        self.ifile.write().insert(lb, ptr);
    }

    #[inline]
    pub fn ifile_clear(&self) {
        self.ifile.write().clear();
        self.inomap.write().clear();
    }

    #[inline]
    pub fn inomap_get(&self, r: u32) -> Option<(tess_format::addr::BlockPtr, u32)> {
        self.inomap.read().get(&r).copied()
    }

    #[inline]
    pub fn inomap_insert(&self, r: u32, ptr: tess_format::addr::BlockPtr, gen_: u32) {
        self.inomap.write().insert(r, (ptr, gen_));
    }

    #[inline]
    pub fn ifile_root(&self) -> Option<tess_format::addr::BlockPtr> {
        self.meta.lock().ifile_root
    }

    #[inline]
    pub fn set_ifile_root(&self, p: Option<tess_format::addr::BlockPtr>) {
        self.meta.lock().ifile_root = p;
    }

    #[inline]
    pub fn vclock(&self) -> u64 {
        self.vclock.load(Ordering::Acquire)
    }

    #[inline]
    pub fn bump_vclock(&self, v: u64) {
        self.vclock.fetch_max(v, Ordering::AcqRel);
    }

    #[inline]
    pub fn is_tracing(&self) -> bool {
        self.trace.load(Ordering::Relaxed)
    }

    pub fn has_heal(&self) -> bool {
        !self.meta.lock().heal.is_empty()
    }

    pub fn take_heal(&self) -> Vec<(Loc, Vec<u8>)> {
        core::mem::take(&mut self.meta.lock().heal)
    }

    pub fn take_stale_rec(&self) -> Option<u64> {
        let mut m = self.meta.lock();
        if m.stale_recs.is_empty() {
            None
        } else {
            Some(m.stale_recs.remove(0))
        }
    }

    pub fn take_events(&self, max: usize) -> Vec<MetaEvent> {
        let mut m = self.meta.lock();
        let n = m.events.len().min(max);
        m.events.drain(..n).collect()
    }

    pub fn has_retry(&self) -> bool {
        !self.meta.lock().retry.is_empty()
    }

    // ---- Shared read-only fast paths (single bucket lock, zero copy) -------

    /// Execute `f` with the cached bytes of `loc` under a single bucket lock
    /// (zero-copy fast path for concurrent `&Fs` read operations, §11.2).
    #[inline]
    pub fn with_ro<R>(&self, loc: Loc, len: usize, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        let g = self.bucket_lock(loc)?.lock();
        let u = g.units.get(&loc)?;
        if u.data.len() == len {
            Some(f(&u.data))
        } else {
            None
        }
    }

    /// Like [`Self::with_ro`], requiring the unit's CRC to be verified already.
    #[inline]
    pub fn with_verified_ro<R>(
        &self,
        loc: Loc,
        len: usize,
        f: impl FnOnce(&[u8]) -> R,
    ) -> Option<R> {
        let g = self.bucket_lock(loc)?.lock();
        let u = g.units.get(&loc)?;
        if u.verified && u.data.len() == len {
            Some(f(&u.data))
        } else {
            None
        }
    }

    /// Zero-copy read snapshot of `loc` (`len` bytes) under a single bucket
    /// lock, returning `(bytes_arc, gen, verified, already_tagged)` for a [`Tx`]
    /// read overlay (§11.10).
    pub fn snapshot_unit(
        &self,
        loc: Loc,
        len: usize,
        expect_key: Option<TokenKey>,
    ) -> Result<UnitSnapshot, FsError> {
        let g = self.bucket_lock(loc).ok_or(FsError::Corrupt)?.lock();
        let u = g.units.get(&loc).ok_or(FsError::Need)?;
        if u.data.len() != len {
            return Err(FsError::Corrupt);
        }
        let ver = u.ver;
        let verified = u.verified;
        let data = Arc::clone(&u.data);
        let already_tagged = expect_key.is_some_and(|k| g.loc_key.get(&loc) == Some(&k));
        Ok((data, ver, verified, already_tagged))
    }

    /// Mutable copy of `loc` (`len` bytes) in a reused bucket spare buffer
    /// under a single bucket lock, for copy-on-write mutation (`Tx::write_in`).
    pub fn snapshot_mut_copy(
        &self,
        loc: Loc,
        len: usize,
        expect_key: Option<TokenKey>,
    ) -> Result<(Vec<u8>, u64, bool), FsError> {
        let mut g = self.bucket_lock(loc).ok_or(FsError::Corrupt)?.lock();
        let (ver, data_len) = match g.units.get(&loc) {
            Some(u) => (u.ver, u.data.len()),
            None => return Err(FsError::Need),
        };
        if data_len != len {
            return Err(FsError::Corrupt);
        }
        let already_tagged = expect_key.is_some_and(|k| g.loc_key.get(&loc) == Some(&k));
        let mut buf = g.take_spare(len);
        if let Some(u) = g.units.get(&loc) {
            buf.extend_from_slice(&u.data);
        }
        Ok((buf, ver, already_tagged))
    }

    /// Copy `src` into a reused spare buffer from `loc`'s bucket pool.
    pub fn take_spare_copy(&self, loc: Loc, src: &[u8]) -> Vec<u8> {
        let mut buf = self.bucket_lock(loc).map_or_else(
            || Vec::with_capacity(src.len()),
            |m| m.lock().take_spare(src.len()),
        );
        buf.extend_from_slice(src);
        buf
    }

    /// Return a spare buffer to `loc`'s bucket pool.
    pub fn recycle_at(&self, loc: Loc, v: Vec<u8>) {
        if v.capacity() < SPARE_MIN {
            return;
        }
        if let Some(m) = self.bucket_lock(loc) {
            m.lock().recycle(v);
        }
    }

    /// The cached bytes of `loc` (`&mut self` exclusive path), or queue a read.
    pub fn get(&mut self, loc: Loc, len: usize) -> Result<&[u8], FsError> {
        let present = self
            .buckets
            .get_mut(cache_bucket_of(loc))
            .is_some_and(|m| m.get_mut().units.contains_key(&loc));
        if !present {
            self.want(loc, len)?;
            return Err(FsError::Need);
        }
        match self
            .buckets
            .get_mut(cache_bucket_of(loc))
            .and_then(|m| m.get_mut().units.get(&loc))
        {
            Some(u) if u.data.len() == len => Ok(&u.data),
            _ => Err(FsError::Corrupt),
        }
    }

    /// The unit at `loc` has other copies `alt` (or none).
    pub fn set_alts(&self, loc: Loc, alt: Alts) {
        if alt.is_none() && !self.has_alts.load(Ordering::Relaxed) {
            return;
        }
        if !alt.is_none() {
            self.has_alts.store(true, Ordering::Release);
        }
        if let Some(m) = self.bucket_lock(loc) {
            m.lock().set_alts(loc, alt);
        }
    }

    /// The block at `first` (`len` bytes) has the other copies `alt` now:
    /// every cached unit inside it takes them, so writes go to the new copies too.
    pub fn rebase_alts(&self, first: Loc, len: u64, alt: Alts) {
        let end = Loc::new(first.disk, first.off + len);
        let mut keys = Vec::new();
        for m in &self.buckets {
            let b = m.lock();
            for (k, _) in b.units.range(first..end) {
                keys.push(*k);
            }
            for (k, _) in b.alts.range(first..end) {
                keys.push(*k);
            }
        }
        for k in keys {
            self.set_alts(k, alt.shifted(k.off - first.off));
        }
        self.set_alts(first, alt);
    }

    pub fn alts_of(&self, loc: Loc) -> Alts {
        self.bucket_lock(loc)
            .map_or(Alts::NONE, |m| m.lock().alts_of(loc))
    }

    /// Record that `loc` is covered by token `key` (strict lock order:
    /// `CACHE_BUCKET -> CACHE_TAG`). Fast path is a single bucket lock when
    /// already tagged with `key`.
    pub fn tag(&self, loc: Loc, key: TokenKey) {
        let old = {
            let Some(m) = self.bucket_lock(loc) else {
                return;
            };
            let mut b = m.lock();
            if b.loc_key.get(&loc) == Some(&key) {
                return;
            }
            let old = b.loc_key.insert(loc, key);
            if let Some(tg) = self.tag_lock(&key) {
                tg.lock().entry(key).or_default().insert(loc);
            }
            old
        };
        if let Some(old) = old
            && old != key
        {
            self.untag_key(old, loc);
        }
    }

    fn untag_key(&self, key: TokenKey, loc: Loc) {
        if let Some(tg) = self.tag_lock(&key) {
            let mut g = tg.lock();
            if let Some(set) = g.get_mut(&key) {
                set.remove(&loc);
                if set.is_empty() {
                    g.remove(&key);
                }
            }
        }
    }

    fn untag(&self, loc: Loc) {
        let old = self
            .bucket_lock(loc)
            .and_then(|m| m.lock().loc_key.remove(&loc));
        if let Some(k) = old {
            self.untag_key(k, loc);
        }
    }

    /// The token `key` was lost: drop the units it covers. `Inval` (and
    /// nothing dropped) if one of them is dirty or pinned.
    pub fn drop_key(&self, key: &TokenKey) -> Result<(), FsError> {
        if *key
            == (TokenKey::InodeObj {
                ino: crate::fs::geo::sysino::INODE_FILE,
            })
            || *key
                == (TokenKey::InodeObj {
                    ino: crate::fs::geo::sysino::INO_ALLOC,
                })
        {
            self.ifile_clear();
        }
        let locs: Vec<Loc> = {
            let Some(tg) = self.tag_lock(key) else {
                return Ok(());
            };
            let g = tg.lock();
            match g.get(key) {
                Some(set) => set.iter().copied().collect(),
                None => return Ok(()),
            }
        };
        for &l in &locs {
            if let Some(m) = self.bucket_lock(l) {
                let b = m.lock();
                if b.pinned.contains(&l) || b.units.get(&l).is_some_and(|u| u.dirty) {
                    return Err(FsError::Inval);
                }
            }
        }
        if let Some(tg) = self.tag_lock(key) {
            tg.lock().remove(key);
        }
        for l in locs {
            self.rd_changed(l);
            if let Some(m) = self.bucket_lock(l) {
                let mut b = m.lock();
                if b.pinned.contains(&l) || b.units.get(&l).is_some_and(|u| u.dirty) {
                    // Concurrent commit dirtied it right before removal: re-tag and fail.
                    if let Some(tg) = self.tag_lock(key) {
                        tg.lock().entry(*key).or_default().insert(l);
                    }
                    return Err(FsError::Inval);
                }
                b.loc_key.remove(&l);
                if let Some(u) = b.units.remove(&l) {
                    let ulen = u.data.len();
                    b.bytes -= ulen;
                    self.bytes.fetch_sub(ulen, Ordering::AcqRel);
                    b.recycle_arc(u.data);
                    if let Some(base) = u.base {
                        b.recycle_arc(base);
                    }
                }
            }
        }
        Ok(())
    }

    /// Whether a read of a unit `key` covers was asked for and has not ended.
    pub fn key_reading(&self, key: &TokenKey) -> bool {
        let locs: Vec<Loc> = {
            let Some(tg) = self.tag_lock(key) else {
                return false;
            };
            let g = tg.lock();
            match g.get(key) {
                Some(set) => set.iter().copied().collect(),
                None => return false,
            }
        };
        let m = self.meta.lock();
        locs.iter()
            .any(|l| m.wanted.contains_key(l) || m.rd.units.contains_key(l))
    }

    /// Whether `loc` is tagged with `key`.
    pub fn tagged(&self, loc: Loc, key: &TokenKey) -> bool {
        self.key_of(loc).as_ref() == Some(key)
    }

    /// The token covering unit `loc`, if it was read under one.
    pub fn key_of(&self, loc: Loc) -> Option<TokenKey> {
        self.bucket_lock(loc)?.lock().loc_key.get(&loc).copied()
    }

    /// Whether giving up `key` must commit first.
    pub fn key_unsettled(&self, key: &TokenKey) -> bool {
        self.any_unsettled() || self.key_busy(key)
    }

    /// The part of [`Cache::key_unsettled`] no key changes.
    pub fn any_unsettled(&self) -> bool {
        !self.qpending.is_empty() || self.any_busy_untagged()
    }

    /// Whether any unit is pinned by an in-flight commit.
    #[inline]
    pub fn has_pinned(&self) -> bool {
        self.has_pinned.load(Ordering::Acquire)
    }

    /// A dirty unit no token covers.
    pub fn any_dirty_untagged(&self) -> bool {
        if self.dirty_bytes.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.buckets.iter().any(|m| {
            let b = m.lock();
            b.dirty_locs.iter().any(|l| !b.loc_key.contains_key(l))
        })
    }

    /// A dirty or pinned (in-flight commit) unit no token covers.
    pub fn any_busy_untagged(&self) -> bool {
        if self.dirty_bytes.load(Ordering::Acquire) == 0 && !self.has_pinned.load(Ordering::Acquire)
        {
            return false;
        }
        self.buckets.iter().any(|m| {
            let b = m.lock();
            b.dirty_locs.iter().any(|l| !b.loc_key.contains_key(l))
                || b.pinned.iter().any(|l| !b.loc_key.contains_key(l))
        })
    }

    /// Whether any dirty or pinned unit is covered by a token matching `pred`,
    /// or by no token at all.
    pub fn any_busy_matching(&self, pred: impl Fn(&TokenKey) -> bool) -> bool {
        if self.dirty_bytes.load(Ordering::Acquire) == 0 && !self.has_pinned.load(Ordering::Acquire)
        {
            return false;
        }
        self.buckets.iter().any(|m| {
            let b = m.lock();
            let busy = |l: &Loc| match b.loc_key.get(l) {
                Some(k) => pred(k),
                None => true,
            };
            b.dirty_locs.iter().any(busy) || b.pinned.iter().any(busy)
        })
    }

    /// The part of [`Cache::key_unsettled`] about `key` itself.
    pub fn key_busy(&self, key: &TokenKey) -> bool {
        let locs: Vec<Loc> = {
            let Some(tg) = self.tag_lock(key) else {
                return false;
            };
            let g = tg.lock();
            match g.get(key) {
                Some(set) => set.iter().copied().collect(),
                None => return false,
            }
        };
        locs.iter().any(|l| {
            self.bucket_lock(*l).is_some_and(|m| {
                let b = m.lock();
                b.pinned.contains(l) || b.units.get(l).is_some_and(|u| u.dirty)
            })
        })
    }

    pub fn contains(&self, loc: Loc) -> bool {
        self.bucket_lock(loc)
            .is_some_and(|m| m.lock().units.contains_key(&loc))
    }

    /// The block at `old` (`len` bytes) is found at `new` from now on.
    pub fn rekey(&self, old: Loc, new: Loc, len: u64) {
        let end = Loc::new(old.disk, old.off + len);
        self.rd_changed_range(old, len);
        self.rd_changed_range(new, len);
        let moved = |l: Loc| Loc::new(new.disk, new.off + (l.off - old.off));
        let mut keys = Vec::new();
        for m in &self.buckets {
            let b = m.lock();
            for (k, _) in b.units.range(old..end) {
                keys.push(*k);
            }
        }
        for k in keys {
            let nk = moved(k);
            let old_tag = self.key_of(k);
            if old_tag.is_some() {
                self.untag(k);
            }
            let (unit, was_pinned, was_dirty) = if let Some(m) = self.bucket_lock(k) {
                let mut b = m.lock();
                let u = b.units.remove(&k);
                let mut wd = false;
                if let Some(ref u) = u {
                    b.bytes -= u.data.len();
                    if u.dirty {
                        b.dirty_bytes -= u.data.len();
                        wd = true;
                    }
                }
                let wp = b.pinned.remove(&k);
                b.dirty_locs.remove(&k);
                for f in b.fifo.iter_mut().filter(|f| **f == k) {
                    *f = Loc::NONE;
                }
                (u, wp, wd)
            } else {
                (None, false, false)
            };
            if let Some(mut u) = unit {
                let ulen = u.data.len();
                u.ver = self.bump_gen();
                if let Some(bs) = u.base.take()
                    && let Ok(v) = Arc::try_unwrap(bs)
                {
                    self.recycle_at(k, v);
                }
                let mut replaced_len = 0usize;
                let mut replaced_dirty = 0usize;
                if let Some(nm) = self.bucket_lock(nk) {
                    let mut nb = nm.lock();
                    if let Some(x) = nb.units.insert(nk, u) {
                        replaced_len = x.data.len();
                        nb.bytes -= replaced_len;
                        if x.dirty {
                            replaced_dirty = x.data.len();
                            nb.dirty_bytes -= replaced_dirty;
                        }
                        nb.recycle_arc(x.data);
                        if let Some(bs) = x.base {
                            nb.recycle_arc(bs);
                        }
                    }
                    nb.bytes += ulen;
                    if was_dirty {
                        nb.dirty_bytes += ulen;
                        nb.dirty_locs.insert(nk);
                    } else {
                        nb.fifo.push_back(nk);
                    }
                    if was_pinned {
                        nb.pinned.insert(nk);
                    }
                }
                if replaced_len > 0 {
                    self.bytes.fetch_sub(replaced_len, Ordering::AcqRel);
                }
                if replaced_dirty > 0 {
                    self.dirty_bytes.fetch_sub(replaced_dirty, Ordering::AcqRel);
                }
            }
            if let Some(t) = old_tag {
                self.tag(nk, t);
            }
        }
        for m in &self.buckets {
            let mut b = m.lock();
            let alts: Vec<Loc> = b.alts.range(old..end).map(|(k, _)| *k).collect();
            for k in alts {
                b.alts.remove(&k);
            }
        }
        let mut meta = self.meta.lock();
        let wanted: Vec<Loc> = meta.wanted.range(old..end).map(|(k, _)| *k).collect();
        for k in wanted {
            meta.wanted.remove(&k);
            meta.wanted_keys.remove(&k);
        }
    }

    /// Whether the cached block at `loc` passed its CRC check.
    pub fn verified(&self, loc: Loc) -> bool {
        self.bucket_lock(loc)
            .and_then(|m| m.lock().units.get(&loc).map(|u| u.verified))
            .unwrap_or(false)
    }

    pub fn set_verified(&self, loc: Loc) {
        if let Some(m) = self.bucket_lock(loc)
            && let Some(u) = m.lock().units.get_mut(&loc)
        {
            u.verified = true;
        }
    }

    /// Queue a read without failing (prefetch / exclusive path).
    pub fn want(&self, loc: Loc, len: usize) -> Result<(), FsError> {
        self.want_key(loc, len, None)
    }

    /// Queue a read with its covering token key (if known).
    pub fn want_key(&self, loc: Loc, len: usize, key: Option<TokenKey>) -> Result<(), FsError> {
        let len = u32::try_from(len).map_err(|_| FsError::Inval)?;
        if !self.contains(loc) {
            let mut m = self.meta.lock();
            m.wanted.insert(loc, len);
            if let Some(k) = key {
                m.wanted_keys.insert(loc, k);
            }
        }
        Ok(())
    }

    /// Forget the reads asked for in `[at, at + len)`.
    pub fn unwant_range(&self, at: Loc, len: u64) {
        let mut m = self.meta.lock();
        if m.wanted.is_empty() {
            return;
        }
        let end = Loc::new(at.disk, at.off.saturating_add(len));
        let gone: Vec<Loc> = m.wanted.range(at..end).map(|(l, _)| *l).collect();
        for l in gone {
            m.wanted.remove(&l);
            m.wanted_keys.remove(&l);
        }
    }

    /// Bytes of reads asked for and not queued yet.
    pub fn wanted_bytes(&self) -> usize {
        self.meta.lock().wanted.values().map(|l| *l as usize).sum()
    }

    /// The cache's capacity in bytes.
    pub fn cap(&self) -> usize {
        self.cap.load(Ordering::Acquire)
    }

    /// Reads to perform, in disk order.
    pub fn take_wanted(&self) -> BTreeMap<Loc, u32> {
        let mut m = self.meta.lock();
        m.wanted_keys.clear();
        core::mem::take(&mut m.wanted)
    }

    /// Reads to perform with their covering token keys, in disk order.
    pub fn take_wanted_with_keys(&self) -> Vec<(Loc, u32, Option<TokenKey>)> {
        let (wanted, mut keys) = {
            let mut m = self.meta.lock();
            (
                core::mem::take(&mut m.wanted),
                core::mem::take(&mut m.wanted_keys),
            )
        };
        let mut out = Vec::with_capacity(wanted.len());
        for (loc, len) in wanted {
            out.push((loc, len, keys.remove(&loc)));
        }
        out
    }

    /// Reads of units `locs` start without the mount lock (§8.1).
    pub fn rd_begin(&self, locs: &[Loc]) -> u64 {
        let mut m = self.meta.lock();
        m.rd.seq += 1;
        for l in locs {
            m.rd.units.entry(*l).or_insert((0, 0)).0 += 1;
        }
        self.rd_running.store(m.rd.units.len(), Ordering::Release);
        m.rd.seq
    }

    /// A read of `loc` begun at `start` ended.
    pub fn rd_end(&self, loc: Loc, start: u64) -> bool {
        let mut m = self.meta.lock();
        let all = m.rd.all;
        let Some(e) = m.rd.units.get_mut(&loc) else {
            return false;
        };
        let current = e.1 < start && all < start;
        e.0 -= 1;
        if e.0 == 0 {
            m.rd.units.remove(&loc);
        }
        self.rd_running.store(m.rd.units.len(), Ordering::Release);
        current
    }

    /// Units being read without the mount lock.
    pub fn rd_running(&self) -> usize {
        self.rd_running.load(Ordering::Acquire)
    }

    fn rd_changed(&self, loc: Loc) {
        if self.rd_running.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut m = self.meta.lock();
        let next = m.rd.seq + 1;
        if let Some(e) = m.rd.units.get_mut(&loc) {
            e.1 = next;
            m.rd.seq = next;
        }
    }

    fn rd_changed_range(&self, at: Loc, len: u64) {
        if self.rd_running.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut m = self.meta.lock();
        if m.rd.units.is_empty() {
            return;
        }
        m.rd.seq += 1;
        let t = m.rd.seq;
        for (_, e) in
            m.rd.units
                .range_mut(at..Loc::new(at.disk, at.off.saturating_add(len)))
        {
            e.1 = t;
        }
    }

    fn rd_changed_all(&self) {
        if self.rd_running.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut m = self.meta.lock();
        if !m.rd.units.is_empty() {
            m.rd.seq += 1;
            m.rd.all = m.rd.seq;
        }
    }

    /// Install bytes read from disk. Ignored if the unit is already cached
    /// (a dirty copy is newer than the disk). Runs under a single bucket lock.
    pub fn fill(&self, loc: Loc, data: Vec<u8>) {
        self.fill_tagged(loc, data, None);
    }

    /// Install bytes read from disk and atomically attach `tag` under the
    /// unit's bucket lock (`CACHE_BUCKET -> CACHE_TAG`) so an evicted/retried
    /// read can never install an untagged phantom unit (§9.4, §11.2).
    pub fn fill_tagged(&self, loc: Loc, data: Vec<u8>, tag: Option<TokenKey>) {
        if let Some(p) = tess_format::block::peek(&data) {
            self.vclock.fetch_max(p.lsn, Ordering::AcqRel);
            if self.trace.load(Ordering::Relaxed) {
                self.note(MetaOp::Read, loc, &p, p.lsn, p.lsn);
            }
        }
        let len = data.len();
        let (inserted, old_tag) = if let Some(m) = self.bucket_lock(loc) {
            let mut b = m.lock();
            if b.units.contains_key(&loc) {
                (false, None)
            } else {
                let ver = self.bump_gen();
                b.bytes += len;
                b.units.insert(
                    loc,
                    Unit {
                        data: Arc::new(data),
                        base: None,
                        ver,
                        dirty: false,
                        verified: false,
                        kind: 0,
                        unsealed: false,
                    },
                );
                b.fifo.push_back(loc);
                let old = if let Some(k) = tag {
                    let prev = b.loc_key.insert(loc, k);
                    if prev != Some(k)
                        && let Some(tg) = self.tag_lock(&k)
                    {
                        tg.lock().entry(k).or_default().insert(loc);
                    }
                    prev.filter(|&o| o != k)
                } else {
                    None
                };
                (true, old)
            }
        } else {
            (false, None)
        };
        if let Some(old) = old_tag {
            self.untag_key(old, loc);
        }
        if inserted {
            self.bytes.fetch_add(len, Ordering::AcqRel);
            self.evict();
        }
    }

    fn evict(&self) {
        let cap = self.cap.load(Ordering::Acquire);
        let mut empty_streak = 0usize;
        while self.bytes.load(Ordering::Acquire) > cap && empty_streak < CACHE_BUCKETS {
            let idx = self.evict_rotor.fetch_add(1, Ordering::Relaxed) & (CACHE_BUCKETS - 1);
            let popped = self.buckets.get(idx).and_then(|m| {
                let mut b = m.lock();
                while let Some(loc) = b.fifo.pop_front() {
                    if loc.is_none() {
                        continue;
                    }
                    if b.units.get(&loc).is_some_and(|u| !u.dirty)
                        && !b.pinned.contains(&loc)
                        && let Some(u) = b.units.remove(&loc)
                    {
                        let ulen = u.data.len();
                        b.bytes -= ulen;
                        if !b.alts.is_empty() {
                            b.alts.remove(&loc);
                        }
                        let old_key = b.loc_key.remove(&loc);
                        b.recycle_arc(u.data);
                        if let Some(base) = u.base {
                            b.recycle_arc(base);
                        }
                        return Some((loc, ulen, old_key));
                    }
                }
                None
            });
            if let Some((loc, ulen, old_key)) = popped {
                empty_streak = 0;
                self.bytes.fetch_sub(ulen, Ordering::AcqRel);
                if let Some(k) = old_key {
                    self.untag_key(k, loc);
                }
            } else {
                empty_streak += 1;
            }
        }
    }

    /// Apply one dirty unit into an already-locked [`CacheBucket`].
    #[allow(clippy::too_many_arguments)]
    fn put_dirty_in_bucket(
        &self,
        b: &mut CacheBucket,
        loc: Loc,
        data: Vec<u8>,
        kind: u16,
        unsealed: bool,
        fresh: bool,
    ) -> (Option<MetaEvent>, usize, usize, usize, usize) {
        let len = data.len();
        let tracing = self.trace.load(Ordering::Relaxed);
        let (was_unsealed, trace_base) = b.units.get(&loc).map_or((false, Some(0u64)), |u| {
            let tb = if tracing && !u.dirty {
                Some(tess_format::block::peek(&u.data).map_or(0, |p| p.lsn))
            } else {
                None
            };
            (u.dirty && u.unsealed, tb)
        });
        let trace_ev = if tracing
            && let Some(base) = trace_base
            && let Some(p) = tess_format::block::peek(&data)
        {
            Some(MetaEvent {
                what: MetaOp::Dirty,
                loc,
                block_type: p.block_type,
                owner: p.owner_ino,
                logical: p.logical,
                base,
                lsn: 0,
            })
        } else {
            None
        };
        let mut old_len = 0usize;
        let mut old_dirty_len = 0usize;
        let old = b.units.remove(&loc);
        let kept_base = match old {
            Some(u) => {
                old_len = u.data.len();
                b.bytes -= old_len;
                if u.dirty {
                    old_dirty_len = u.data.len();
                    b.dirty_bytes -= old_dirty_len;
                    b.recycle_arc(u.data);
                    if fresh {
                        if let Some(bs) = u.base {
                            b.recycle_arc(bs);
                        }
                        None
                    } else {
                        u.base
                    }
                } else if fresh {
                    b.recycle_arc(u.data);
                    if let Some(bs) = u.base {
                        b.recycle_arc(bs);
                    }
                    None
                } else {
                    if let Some(bs) = u.base {
                        b.recycle_arc(bs);
                    }
                    if u.data.len() == len {
                        Some(u.data)
                    } else {
                        b.recycle_arc(u.data);
                        None
                    }
                }
            }
            None => None,
        };
        let ver = self.bump_gen();
        b.units.insert(
            loc,
            Unit {
                data: Arc::new(data),
                base: kept_base,
                ver,
                dirty: true,
                verified: true,
                kind,
                unsealed: unsealed || was_unsealed,
            },
        );
        b.bytes += len;
        b.dirty_bytes += len;
        b.dirty_locs.insert(loc);
        (trace_ev, old_len, len, old_dirty_len, len)
    }

    /// Store a modified unit as dirty (single-bucket lock).
    fn put_dirty(&self, loc: Loc, data: Vec<u8>, kind: u16, unsealed: bool, fresh: bool) {
        let res = self.bucket_lock(loc).map(|m| {
            let mut b = m.lock();
            self.put_dirty_in_bucket(&mut b, loc, data, kind, unsealed, fresh)
        });
        if let Some((trace_ev, old_len, new_len, old_dirty, new_dirty)) = res {
            self.adjust_bytes(old_len, new_len, old_dirty, new_dirty);
            self.rd_changed(loc);
            if let Some(ev) = trace_ev {
                self.push_event(ev);
            }
        }
    }

    #[inline]
    fn adjust_bytes(&self, old_len: usize, new_len: usize, old_dirty: usize, new_dirty: usize) {
        if new_len >= old_len {
            let d = new_len - old_len;
            if d > 0 {
                self.bytes.fetch_add(d, Ordering::AcqRel);
            }
        } else {
            self.bytes.fetch_sub(old_len - new_len, Ordering::AcqRel);
        }
        if new_dirty >= old_dirty {
            let d = new_dirty - old_dirty;
            if d > 0 {
                self.dirty_bytes.fetch_add(d, Ordering::AcqRel);
            }
        } else {
            self.dirty_bytes
                .fetch_sub(old_dirty - new_dirty, Ordering::AcqRel);
        }
    }

    /// A copy of the cached unit at `loc` (`len` bytes), in a reused buffer.
    pub fn copy_of(&self, loc: Loc, len: usize) -> Result<Vec<u8>, FsError> {
        match self.snapshot_mut_copy(loc, len, None) {
            Ok((v, _, _)) => Ok(v),
            Err(FsError::Need) => {
                self.want(loc, len)?;
                Err(FsError::Need)
            }
            Err(e) => Err(e),
        }
    }

    pub fn bytes(&self) -> usize {
        self.bytes.load(Ordering::Acquire)
    }

    pub fn dirty_bytes(&self) -> usize {
        self.dirty_bytes.load(Ordering::Acquire)
    }

    pub fn set_cap(&self, cap: usize) {
        self.cap.store(cap, Ordering::Release);
        self.evict();
    }

    /// Iterate dirty units when the caller has exclusive `&mut Cache` access.
    pub fn dirty(&mut self) -> alloc::vec::IntoIter<Dirty<'_>> {
        // Plain loop (not flat_map/filter_map) to keep v0 mangled symbol names
        // short enough for kernel objtool (__pfx_).
        let mut out = Vec::new();
        for m in &mut self.buckets {
            let b = m.get_mut();
            let alts = &b.alts;
            let units = &b.units;
            for l in &b.dirty_locs {
                let Some(u) = units.get(l) else {
                    continue;
                };
                if !u.dirty {
                    continue;
                }
                let alt = if alts.is_empty() {
                    Alts::NONE
                } else {
                    alts.get(l).copied().unwrap_or(Alts::NONE)
                };
                out.push(Dirty {
                    loc: *l,
                    alt,
                    kind: u.kind,
                    data: u.data.as_slice(),
                    base: u.base.as_deref().map(Vec::as_slice),
                });
            }
        }
        out.into_iter()
    }

    /// Compute the CRC of every dirty metadata block changed since it was
    /// last sealed; before the dirty units are written (journal commit).
    pub fn seal_dirty(&self) {
        let v = self.vclock.load(Ordering::Acquire) + 1;
        let tracing = self.trace.load(Ordering::Relaxed);
        let mut stamped = false;
        let mut ev = Vec::new();
        for m in &self.buckets {
            let mut b = m.lock();
            let dirty: Vec<Loc> = b.dirty_locs.iter().copied().collect();
            for l in dirty {
                if let Some(u) = b.units.get_mut(&l)
                    && u.dirty
                    && u.unsealed
                {
                    let data = Arc::make_mut(&mut u.data);
                    let p = tess_format::block::peek(data);
                    if p.is_some() && tess_format::block::set_lsn(data, v).is_ok() {
                        stamped = true;
                    }
                    let _ = tess_format::block::reseal(data);
                    u.unsealed = false;
                    if let (true, Some(p)) = (tracing, p) {
                        ev.push((l, p));
                    }
                }
            }
        }
        if stamped {
            self.vclock.fetch_max(v, Ordering::AcqRel);
        }
        for (l, p) in ev {
            self.note(MetaOp::Write, l, &p, p.lsn, v);
        }
    }

    /// Turn tracing on or off (off forgets what was seen).
    pub fn set_trace(&self, on: bool) {
        self.trace.store(on, Ordering::Release);
        if !on {
            let mut m = self.meta.lock();
            m.events.clear();
            m.seen.clear();
        }
    }

    /// Record a traced event; reads of an older version than seen before
    /// are reported as `StaleRead`.
    pub fn note(&self, what: MetaOp, loc: Loc, p: &tess_format::block::Peek, base: u64, lsn: u64) {
        let mut m = self.meta.lock();
        let mut what = what;
        let mut lsn = lsn;
        match m.seen.get(&loc) {
            Some((q, newest)) if q.same_block(p) && what == MetaOp::Read && *newest > p.lsn => {
                what = MetaOp::StaleRead;
                lsn = *newest;
            }
            _ => {}
        }
        let newest = match m.seen.get(&loc) {
            Some((q, n)) if q.same_block(p) => (*n).max(lsn),
            _ => lsn,
        };
        if m.seen.len() >= 1 << 20 {
            m.seen.clear();
        }
        m.seen.insert(loc, (*p, newest));
        if m.events.len() < 1 << 16 {
            m.events.push(MetaEvent {
                what,
                loc,
                block_type: p.block_type,
                owner: p.owner_ino,
                logical: p.logical,
                base,
                lsn,
            });
        }
    }

    /// Record an inode allocated from a stale record (up to 16).
    pub fn note_stale_rec(&self, ino: u64) {
        let mut m = self.meta.lock();
        if m.stale_recs.len() < 16 && !m.stale_recs.contains(&ino) {
            m.stale_recs.push(ino);
        }
    }

    /// Queue a traced event (dropped past 64k events not taken).
    pub fn push_event(&self, e: MetaEvent) {
        let mut m = self.meta.lock();
        if m.events.len() < 1 << 16 {
            m.events.push(e);
        }
    }

    /// After the dirty units reached their home locations.
    pub fn mark_all_clean(&self) {
        for m in &self.buckets {
            let mut b = m.lock();
            for l in core::mem::take(&mut b.dirty_locs) {
                if let Some(u) = b.units.get_mut(&l)
                    && u.dirty
                {
                    u.dirty = false;
                    let base = u.base.take();
                    b.fifo.push_back(l);
                    if let Some(bs) = base {
                        b.recycle_arc(bs);
                    }
                }
            }
            let bd = b.dirty_bytes;
            b.dirty_bytes = 0;
            if bd > 0 {
                self.dirty_bytes.fetch_sub(bd, Ordering::AcqRel);
            }
        }
        self.evict();
    }

    /// [`Cache::mark_all_clean`] for a commit whose home writes run on:
    /// the units are pinned until [`Cache::unpin`].
    pub fn mark_all_clean_pinned(&self) {
        let mut any_pinned = false;
        for m in &self.buckets {
            let mut b = m.lock();
            for l in core::mem::take(&mut b.dirty_locs) {
                if let Some(u) = b.units.get_mut(&l)
                    && u.dirty
                {
                    u.dirty = false;
                    let base = u.base.take();
                    b.pinned.insert(l);
                    any_pinned = true;
                    if let Some(bs) = base {
                        b.recycle_arc(bs);
                    }
                }
            }
            let bd = b.dirty_bytes;
            b.dirty_bytes = 0;
            if bd > 0 {
                self.dirty_bytes.fetch_sub(bd, Ordering::AcqRel);
            }
        }
        if any_pinned {
            self.has_pinned.store(true, Ordering::Release);
        }
    }

    /// The pinned units are home: evictable again.
    pub fn unpin(&self) {
        for m in &self.buckets {
            let mut b = m.lock();
            for l in core::mem::take(&mut b.pinned) {
                if b.units.get(&l).is_some_and(|u| !u.dirty) {
                    b.fifo.push_back(l);
                }
            }
        }
        self.has_pinned.store(false, Ordering::Release);
        self.evict();
    }

    /// Remove the clean unit at `loc` and return its bytes.
    pub fn take(&self, loc: Loc) -> Option<Vec<u8>> {
        self.rd_changed(loc);
        let (data, old_key) = {
            let mut b = self.bucket_lock(loc)?.lock();
            if !b.units.get(&loc).is_some_and(|u| !u.dirty) || b.pinned.contains(&loc) {
                return None;
            }
            let u = b.units.remove(&loc)?;
            let ulen = u.data.len();
            b.bytes -= ulen;
            self.bytes.fetch_sub(ulen, Ordering::AcqRel);
            if !b.alts.is_empty() {
                b.alts.remove(&loc);
            }
            let old_key = b.loc_key.remove(&loc);
            if let Some(base) = u.base {
                b.recycle_arc(base);
            }
            (
                Arc::try_unwrap(u.data).unwrap_or_else(|a| (*a).clone()),
                old_key,
            )
        };
        if let Some(k) = old_key {
            self.untag_key(k, loc);
        }
        Some(data)
    }

    pub fn forget(&self, loc: Loc) {
        self.rd_changed(loc);
        let old_key = if let Some(m) = self.bucket_lock(loc) {
            let mut b = m.lock();
            if b.units.get(&loc).is_some_and(|u| !u.dirty)
                && !b.pinned.contains(&loc)
                && let Some(u) = b.units.remove(&loc)
            {
                let ulen = u.data.len();
                b.bytes -= ulen;
                self.bytes.fetch_sub(ulen, Ordering::AcqRel);
                let old_key = b.loc_key.remove(&loc);
                b.recycle_arc(u.data);
                if let Some(base) = u.base {
                    b.recycle_arc(base);
                }
                old_key
            } else {
                None
            }
        } else {
            None
        };
        if let Some(k) = old_key {
            self.untag_key(k, loc);
        }
    }

    /// The unit at `loc` (`len` bytes) failed its check: read it again from
    /// its next copy not in `skip`.
    pub fn retry_copy(&self, loc: Loc, len: usize, skip: impl Fn(u32) -> bool) -> bool {
        let alt0 = self.alts_of(loc);
        let (mut tried, alt) = {
            let m = self.meta.lock();
            m.retry.get(&loc).copied().unwrap_or((0, alt0))
        };
        if alt.is_none() {
            return false;
        }
        let copies: Vec<Loc> = core::iter::once(loc).chain(alt.iter().copied()).collect();
        loop {
            tried += 1;
            let Some(c) = copies.get(usize::from(tried) - 1) else {
                self.meta.lock().retry.remove(&loc);
                return false;
            };
            if !skip(c.disk) {
                break;
            }
        }
        let key = self.key_of(loc);
        self.meta.lock().retry.insert(loc, (tried, alt));
        self.forget(loc);
        if let Some(k) = key {
            self.tag(loc, k);
        }
        let _ = self.want_key(loc, len, key);
        true
    }

    /// Like [`Self::retry_copy`], recording the retry read into `op` instead of global `wanted`.
    pub fn retry_copy_in(
        &self,
        op: &mut OpCtx,
        loc: Loc,
        len: usize,
        skip: impl Fn(u32) -> bool,
    ) -> bool {
        let alt0 = self.alts_of(loc);
        let (mut tried, alt) = {
            let m = self.meta.lock();
            m.retry.get(&loc).copied().unwrap_or((0, alt0))
        };
        if alt.is_none() {
            return false;
        }
        let copies: Vec<Loc> = core::iter::once(loc).chain(alt.iter().copied()).collect();
        loop {
            tried += 1;
            let Some(c) = copies.get(usize::from(tried) - 1) else {
                self.meta.lock().retry.remove(&loc);
                return false;
            };
            if !skip(c.disk) {
                break;
            }
        }
        let key = self.key_of(loc);
        self.meta.lock().retry.insert(loc, (tried, alt));
        self.forget(loc);
        if let Some(k) = key {
            self.tag(loc, k);
        }
        if let Ok(n) = u32::try_from(len) {
            op.want_read(loc, n, key);
        }
        true
    }

    /// The cached units (their data and block type) starting in `[at, at + len)`.
    pub fn units_with_copy_in(&self, at: Loc, len: u64) -> Vec<(Vec<u8>, u16)> {
        let end = Loc::new(at.disk, at.off + len);
        let mut out = Vec::new();
        for m in &self.buckets {
            let b = m.lock();
            for (_, u) in b.units.range(at..end) {
                out.push(((*u.data).clone(), u.kind));
            }
        }
        if out.is_empty() {
            let inside = |l: &Loc| l.disk == at.disk && l.off >= at.off && l.off < end.off;
            for m in &self.buckets {
                let b = m.lock();
                for (loc, a) in &b.alts {
                    if a.iter().any(inside)
                        && let Some(u) = b.units.get(loc)
                    {
                        out.push(((*u.data).clone(), u.kind));
                    }
                }
            }
        }
        out
    }

    /// The unit at `loc` (`len` bytes) passed its check after copies before it failed.
    #[inline(never)]
    pub fn healed(&self, loc: Loc, len: usize, skip: &dyn Fn(u32) -> bool) {
        let Some((tried, alt)) = self.meta.lock().retry.remove(&loc) else {
            return;
        };
        let Some(good) = self
            .bucket_lock(loc)
            .and_then(|m| m.lock().units.get(&loc).map(|u| (*u.data).clone()))
        else {
            return;
        };
        if good.len() != len {
            return;
        }
        let copies: Vec<Loc> = core::iter::once(loc).chain(alt.iter().copied()).collect();
        let mut m = self.meta.lock();
        for c in copies.iter().take(usize::from(tried).saturating_sub(1)) {
            if !skip(c.disk) {
                m.heal.push((*c, good.clone()));
            }
        }
    }

    /// The copy the next read of `loc` goes to, if it is being read copy by copy.
    pub fn retry_source(&self, loc: Loc) -> Option<Loc> {
        let m = self.meta.lock();
        let (tried, alt) = m.retry.get(&loc)?;
        core::iter::once(loc)
            .chain(alt.iter().copied())
            .nth(usize::from(*tried).checked_sub(1)?)
    }

    pub fn forget_range(&self, disk: u32, off: u64, len: u64) {
        self.rd_changed_range(Loc::new(disk, off), len);
        let lo = Loc::new(disk, off);
        let hi = Loc::new(disk, off + len);
        let mut keys = Vec::new();
        for m in &self.buckets {
            let b = m.lock();
            for (l, u) in b.units.range(lo..hi) {
                if !u.dirty {
                    keys.push(*l);
                }
            }
        }
        for l in keys {
            self.forget(l);
        }
    }

    /// Forget everything, dirty units too (forced shutdown).
    pub fn drop_all(&self) {
        self.rd_changed_all();
        self.ifile_clear();
        self.qpending.clear();
        for m in &self.buckets {
            let mut b = m.lock();
            b.units.clear();
            b.alts.clear();
            b.fifo.clear();
            b.pinned.clear();
            b.dirty_locs.clear();
            b.loc_key.clear();
            b.bytes = 0;
            b.dirty_bytes = 0;
        }
        for tg in &self.tags {
            tg.lock().clear();
        }
        self.bytes.store(0, Ordering::Release);
        self.dirty_bytes.store(0, Ordering::Release);
        self.has_pinned.store(false, Ordering::Release);
        let mut m = self.meta.lock();
        m.wanted.clear();
        m.wanted_keys.clear();
    }

    /// Drop every clean unit; dirty ones are kept. A location with no
    /// unit keeps its tag: a read asked for under its token may be queued,
    /// and the token is not given up before that read ends.
    pub fn drop_clean(&self) {
        self.rd_changed_all();
        self.ifile_clear();
        let mut total_bytes = 0usize;
        for tg in &self.tags {
            tg.lock().clear();
        }
        for m in &self.buckets {
            let mut guard = m.lock();
            let b = &mut *guard;
            let mut bbytes = 0usize;
            let pinned = &b.pinned;
            let mut dropped = BTreeSet::new();
            b.units.retain(|l, u| {
                let keep = u.dirty || pinned.contains(l);
                if keep {
                    bbytes += u.data.len();
                } else {
                    dropped.insert(*l);
                }
                keep
            });
            b.bytes = bbytes;
            total_bytes += bbytes;
            b.fifo.clear();
            let units = &b.units;
            b.alts.retain(|l, _| units.contains_key(l));
            let old = core::mem::take(&mut b.loc_key);
            for (l, k) in old {
                if !dropped.contains(&l) {
                    b.loc_key.insert(l, k);
                    if let Some(tg) = self.tag_lock(&k) {
                        tg.lock().entry(k).or_default().insert(l);
                    }
                }
            }
        }
        self.bytes.store(total_bytes, Ordering::Release);
        let mut m = self.meta.lock();
        m.wanted.clear();
        m.wanted_keys.clear();
    }
}

/// A data copy of a transaction: `len` bytes from `from` (or one of its
/// copies) to `to` and its copies.
#[derive(Debug, Clone, Copy)]
pub struct Copy {
    pub from: Loc,
    pub from_alt: Alts,
    pub to: Loc,
    pub alt: Alts,
    pub len: u64,
    /// Another copy of the block is good without this one: see
    /// [`IoReq::Copy`](super::IoReq::Copy).
    pub spare: bool,
}

/// A subblock range freed by a transaction on `(disk, block)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreedSpan {
    pub disk: u32,
    pub block: u64,
    pub mask: u32,
    pub whole: bool,
}

/// Allocator cursor/hint updates deferred until a concurrent transaction commits (§11.2).
#[derive(Clone, Default)]
pub struct AllocHints {
    pub ino_hints: Vec<(u32, u64)>,
    pub ino_units: Vec<(u32, u64)>,
    pub block_hints: Vec<(u32, u32, u64)>,
    pub sub_hints: Vec<(u32, u32, u64)>,
    pub disk_rotors: Vec<(u32, usize)>,
}

/// Side effects of a committed transaction.
pub struct Effects {
    pub zero: Vec<(Loc, Alts, u64)>,
    /// Partial-block zeroing of existing blocks whose stored data checksum was
    /// cleared in this transaction (§7.6): must run after the clearing commit.
    pub post_zero: Vec<(Loc, Alts, u64)>,
    pub commit_first: bool,
    pub copy: Vec<Copy>,
    pub data: Vec<(Loc, Alts, Vec<u8>)>,
    pub freed: Vec<FreedSpan>,
    pub allocated: u64,
    pub allocated_disks: Vec<u32>,
    pub owners: Vec<(Loc, u64, u64)>,
    pub short: Vec<u64>,
    pub seg_free: Vec<((u32, u32), u32)>,
    pub ino_used: Vec<(u32, u32)>,
    pub ino_delta: i64,
    pub alloc_hints: Option<alloc::boxed::Box<AllocHints>>,
}

/// Changes made by one operation, merged into the cache on success.
#[derive(Clone, Default)]
pub struct Tx {
    w: BTreeMap<Loc, (Vec<u8>, u16)>,
    /// Zero-copy read snapshots `(bytes_arc, verified)` taken from [`Cache`]
    /// under single-bucket locks during this op.
    r: BTreeMap<Loc, (Arc<Vec<u8>>, bool)>,
    /// Generation of every unit read from [`Cache`] (`src_loc -> gen`), validated
    /// atomically at [`Tx::commit_concurrent`].
    read_set: BTreeMap<Loc, u64>,
    /// Metadata tokens checked during this op (`key -> strongest mode`),
    /// re-validated at [`Tx::commit_concurrent`] so a concurrent revoke cannot race.
    keys: BTreeMap<TokenKey, Mode>,
    /// Deferred unit tags to record atomically on commit.
    tags: BTreeMap<Loc, TokenKey>,
    /// Deferred replica alts to record on commit.
    alts: BTreeMap<Loc, Alts>,
    /// Metadata blocks of `w` whose CRC is computed in [`Cache::seal_dirty`].
    unsealed: BTreeSet<Loc>,
    /// Units created from scratch by [`Tx::create`] (must log full image, not delta).
    created: BTreeSet<Loc>,
    /// Ranges to zero on disk before the next data or metadata write.
    pub zero: Vec<(Loc, Alts, u64)>,
    /// Data copies (copy-on-write of a block shared with a snapshot, §16.1).
    pub copy: Vec<Copy>,
    /// Data written outside the journal before the transaction commits.
    pub data: Vec<(Loc, Alts, Vec<u8>)>,
    /// Subblock spans freed by this transaction.
    pub freed: Vec<FreedSpan>,
    /// Blocks allocated by this transaction.
    pub allocated: u64,
    /// Quota usage changes, merged into [`Cache::qpending`] on apply.
    pub qdelta: Vec<((u8, u32), QDelta)>,
    /// Rarely used parts, boxed.
    x: Option<alloc::boxed::Box<TxExtra>>,
}

/// The rarely used parts of a [`Tx`].
#[derive(Clone, Default)]
pub struct TxExtra {
    moves: Vec<(Loc, Loc, u64)>,
    pub rebase: Vec<(Loc, u64, Alts)>,
    pub ifile_root: Option<tess_format::addr::BlockPtr>,
    pub owners: Vec<(Loc, u64, u64)>,
    pub short: Vec<u64>,
    /// A copy on a down disk went stale for the write it is mapped for.
    pub marked_stale: bool,
    pub seg_free: Vec<((u32, u32), u32)>,
    pub ino_used: Vec<(u32, u32)>,
    pub ino_delta: i64,
    pub allocated_disks: Vec<u32>,
    pub alloc_hints: Option<alloc::boxed::Box<AllocHints>>,
    /// The journal must commit before the data writes this was mapped for:
    /// a block pointer had `ptr_flags::HAS_CSUM` cleared (§7.6; also before
    /// partial zeroing), or a stale bit set for a write of another node
    /// (§12.4a).
    pub commit_first: bool,
    /// Partial-block zeroing queued after a `HAS_CSUM` clear commits (§7.6).
    pub post_zero: Vec<(Loc, Alts, u64)>,
    /// Inodes allocated from a non-free/dirty record cleared in this
    /// transaction (§7.5); drained into `Cache::stale_recs` only on commit.
    pub stale_recs: Vec<u64>,
}

impl TxExtra {
    pub fn hints(&mut self) -> &mut AllocHints {
        self.alloc_hints.get_or_insert_with(Default::default)
    }
}

impl Tx {
    /// Whether this transaction modified any cached metadata units.
    #[inline]
    pub fn has_writes(&self) -> bool {
        !self.w.is_empty()
    }

    /// Whether its commit must be durable before the data it maps is written.
    #[inline]
    pub fn commit_first(&self) -> bool {
        self.x.as_ref().is_some_and(|x| x.commit_first)
    }

    /// Whether this transaction queued post-commit partial-block zeroing.
    #[inline]
    pub fn has_post_zero(&self) -> bool {
        self.x.as_ref().is_some_and(|x| !x.post_zero.is_empty())
    }

    /// The rarely used parts, made on first use.
    pub fn x(&mut self) -> &mut TxExtra {
        self.x.get_or_insert_with(Default::default)
    }

    /// Block 0 of the inode file as this transaction left it.
    pub fn ifile_root(&self) -> Option<tess_format::addr::BlockPtr> {
        self.x.as_ref().and_then(|x| x.ifile_root)
    }

    /// Count blocks allocated by this transaction on disks matching `f`.
    pub fn allocated_on_disks(&self, mut f: impl FnMut(u32) -> bool) -> u64 {
        self.x.as_ref().map_or(0, |x| {
            x.allocated_disks.iter().filter(|&&d| f(d)).count() as u64
        })
    }

    /// Record a token key checked by this operation (retaining strongest mode).
    pub fn note_key(&mut self, key: TokenKey, mode: Mode) {
        self.keys
            .entry(key)
            .and_modify(|cur| {
                if !crate::tok::covers(*cur, mode) {
                    *cur = mode;
                }
            })
            .or_insert(mode);
    }

    /// Record a unit tag to ensure at commit.
    pub fn note_tag(&mut self, loc: Loc, key: TokenKey) {
        self.tags.insert(loc, key);
    }

    /// Pending deferred token tag recorded for `loc`, if any.
    pub fn tag_of(&self, loc: Loc) -> Option<TokenKey> {
        self.tags.get(&loc).copied()
    }

    /// Whether `src` was read in this transaction and already marked CRC-verified.
    pub fn is_verified(&self, src: Loc) -> bool {
        self.r.get(&src).is_some_and(|(_, v)| *v)
    }

    /// Mark an already-read snapshot as verified so repeat checks in the same tx skip CRC.
    pub fn mark_verified(&mut self, src: Loc) {
        if let Some((_, v)) = self.r.get_mut(&src) {
            *v = true;
        }
    }

    /// Record replica alts resolved for `loc`.
    pub fn note_alts(&mut self, loc: Loc, alt: Alts) {
        if !alt.is_none() {
            self.alts.insert(loc, alt);
        }
    }

    /// Where the unit at `loc` is read from.
    pub fn src(&self, loc: Loc) -> Loc {
        let Some(x) = self.x.as_ref() else {
            return loc;
        };
        for (old, new, len) in &x.moves {
            if loc.disk == new.disk && loc.off >= new.off && loc.off < new.off + len {
                return Loc::new(old.disk, old.off + (loc.off - new.off));
            }
        }
        loc
    }

    /// The metadata block at `old` (`len` bytes) is at `new` from now on.
    pub fn rekey(&mut self, old: Loc, new: Loc, len: u64) {
        let old = self.src(old);
        self.x().moves.push((old, new, len));
        let end = Loc::new(old.disk, old.off + len);
        let moved = |l: Loc| Loc::new(new.disk, new.off + (l.off - old.off));
        let keys: Vec<Loc> = self.w.range(old..end).map(|(k, _)| *k).collect();
        for k in keys {
            if let Some(v) = self.w.remove(&k) {
                self.w.insert(moved(k), v);
            }
            if self.unsealed.remove(&k) {
                self.unsealed.insert(moved(k));
            }
            if self.created.remove(&k) {
                self.created.insert(moved(k));
            }
        }
    }

    /// Like [`Tx::read_in`], also returning whether the unit is already trusted
    /// (in the dirty overlay `w`, or already CRC-verified in the cache).
    pub fn read_in_verified<L: LockBackend>(
        &mut self,
        cache: &Cache<L>,
        op: Option<&mut OpCtx>,
        loc: Loc,
        len: usize,
    ) -> Result<(&[u8], bool), FsError> {
        if self.w.contains_key(&loc) {
            let (d, _) = self.w.get(&loc).ok_or(FsError::Corrupt)?;
            return if d.len() == len {
                Ok((d, true))
            } else {
                Err(FsError::Corrupt)
            };
        }
        let src = self.src(loc);
        if !self.r.contains_key(&src) {
            let expect_key = self.tags.get(&src).copied();
            match cache.snapshot_unit(src, len, expect_key) {
                Ok((buf, ver, verified, already_tagged)) => {
                    self.read_set.entry(src).or_insert(ver);
                    if already_tagged {
                        self.tags.remove(&src);
                    }
                    self.r.insert(src, (buf, verified));
                }
                Err(FsError::Need) => {
                    if let Some(k) = expect_key {
                        cache.tag(src, k);
                    }
                    if let Some(op) = op {
                        let n = u32::try_from(len).map_err(|_| FsError::Inval)?;
                        op.want_read(src, n, expect_key);
                    } else {
                        cache.want_key(src, len, expect_key)?;
                    }
                    return Err(FsError::Need);
                }
                Err(e) => return Err(e),
            }
        }
        let (buf, verified) = self.r.get(&src).ok_or(FsError::Corrupt)?;
        if buf.len() == len {
            Ok((buf, *verified))
        } else {
            Err(FsError::Corrupt)
        }
    }

    /// Read `loc` (`len` bytes) via the overlay or a single-bucket cache
    /// snapshot, recording `(src_loc, gen)` in `read_set`. On cache miss,
    /// records the read in `op` (when `Some`) or in `cache.wanted` (when `None`).
    pub fn read_in<L: LockBackend>(
        &mut self,
        cache: &Cache<L>,
        op: Option<&mut OpCtx>,
        loc: Loc,
        len: usize,
    ) -> Result<&[u8], FsError> {
        self.read_in_verified(cache, op, loc, len).map(|(b, _)| b)
    }

    /// Convenience wrapper for single-threaded / legacy callers.
    pub fn read<L: LockBackend>(
        &mut self,
        cache: &Cache<L>,
        loc: Loc,
        len: usize,
    ) -> Result<&[u8], FsError> {
        self.read_in(cache, None, loc, len)
    }

    /// Writable copy of a unit (copies from an existing zero-copy read snapshot
    /// or cache unit into a bucket spare buffer).
    pub fn write_in<L: LockBackend>(
        &mut self,
        cache: &Cache<L>,
        op: Option<&mut OpCtx>,
        loc: Loc,
        len: usize,
        kind: u16,
    ) -> Result<&mut [u8], FsError> {
        if !self.w.contains_key(&loc) {
            let src = self.src(loc);
            let buf = if let Some((arc, _)) = self.r.remove(&src) {
                if arc.len() != len {
                    return Err(FsError::Corrupt);
                }
                cache.take_spare_copy(src, &arc)
            } else {
                let expect_key = self.tags.get(&src).copied();
                match cache.snapshot_mut_copy(src, len, expect_key) {
                    Ok((b, ver, already_tagged)) => {
                        self.read_set.entry(src).or_insert(ver);
                        if already_tagged {
                            self.tags.remove(&src);
                        }
                        b
                    }
                    Err(FsError::Need) => {
                        if let Some(k) = expect_key {
                            cache.tag(src, k);
                        }
                        if let Some(op) = op {
                            let n = u32::try_from(len).map_err(|_| FsError::Inval)?;
                            op.want_read(src, n, expect_key);
                        } else {
                            cache.want_key(src, len, expect_key)?;
                        }
                        return Err(FsError::Need);
                    }
                    Err(e) => return Err(e),
                }
            };
            self.w.insert(loc, (buf, kind));
        }
        let e = self.w.get_mut(&loc).ok_or(FsError::Corrupt)?;
        if e.0.len() == len {
            Ok(&mut e.0)
        } else {
            Err(FsError::Corrupt)
        }
    }

    /// Convenience wrapper for single-threaded / legacy callers.
    pub fn write<L: LockBackend>(
        &mut self,
        cache: &Cache<L>,
        loc: Loc,
        len: usize,
        kind: u16,
    ) -> Result<&mut [u8], FsError> {
        self.write_in(cache, None, loc, len, kind)
    }

    /// Whether this transaction wrote `loc`.
    pub fn has(&self, loc: Loc) -> bool {
        self.w.contains_key(&loc)
    }

    /// The metadata block at `loc` (in `w`) gets its CRC at commit.
    pub fn unsealed(&mut self, loc: Loc) {
        self.unsealed.insert(loc);
    }

    /// A fresh zero-filled unit that does not need to be read first.
    pub fn create(&mut self, loc: Loc, len: usize, kind: u16) -> &mut [u8] {
        self.created.insert(loc);
        let e = self.w.entry(loc).or_insert_with(|| (Vec::new(), kind));
        e.0 = vec![0; len];
        e.1 = kind;
        &mut e.0
    }

    pub fn is_empty(&self) -> bool {
        self.w.is_empty() && self.zero.is_empty() && self.data.is_empty() && self.freed.is_empty()
    }

    /// The bytes of the units it changed: at most what it adds to
    /// [`Cache::dirty_bytes`].
    pub fn bytes(&self) -> u64 {
        self.w.values().map(|(d, _)| d.len() as u64).sum()
    }

    /// Drop an aborted transaction: its modified unit copies go back to bucket spare pools.
    #[inline(never)]
    pub fn discard<L: LockBackend>(&mut self, cache: &Cache<L>) {
        for (loc, (data, _)) in core::mem::take(&mut self.w) {
            cache.recycle_at(loc, data);
        }
        self.r.clear();
    }

    /// Restore this transaction to `saved`, recycling any unit buffers allocated after.
    #[inline(never)]
    pub fn rollback_to<L: LockBackend>(&mut self, saved: Self, cache: &Cache<L>) {
        let old_w = core::mem::take(&mut self.w);
        *self = saved;
        for (loc, (data, _)) in old_w {
            if !self.w.contains_key(&loc) {
                cache.recycle_at(loc, data);
            }
        }
    }

    /// Merge into the cache (exclusive `&mut Fs` path); returns the side effects.
    pub fn apply<L: LockBackend>(mut self, cache: &Cache<L>) -> Effects {
        self.r.clear();
        let x = self.x.map(|b| *b).unwrap_or_default();
        for (old, new, len) in &x.moves {
            cache.rekey(*old, *new, *len);
        }
        for (loc, alt) in self.alts {
            cache.set_alts(loc, alt);
        }
        for (loc, (data, kind)) in self.w {
            let unsealed = self.unsealed.contains(&loc);
            let fresh = self.created.contains(&loc);
            cache.put_dirty(loc, data, kind, unsealed, fresh);
        }
        for (loc, key) in self.tags {
            cache.tag(loc, key);
        }
        for (l, len, alt) in &x.rebase {
            cache.rebase_alts(*l, *len, *alt);
        }
        if let Some(p) = x.ifile_root {
            cache.set_ifile_root(Some(p));
        }
        for (key, d) in self.qdelta {
            cache.qpending.add(key, d);
        }
        for ino in x.stale_recs {
            cache.note_stale_rec(ino);
        }
        Effects {
            zero: self.zero,
            post_zero: x.post_zero,
            commit_first: x.commit_first,
            copy: self.copy,
            data: self.data,
            owners: x.owners,
            short: x.short,
            seg_free: x.seg_free,
            ino_used: x.ino_used,
            ino_delta: x.ino_delta,
            freed: self.freed,
            allocated: self.allocated,
            allocated_disks: x.allocated_disks,
            alloc_hints: x.alloc_hints,
        }
    }

    /// Atomically validate and commit this transaction under GPFS-aligned
    /// sharded bucket locks (§11.2, §11.10).
    ///
    /// - Common case ($\le 7$ unique cache buckets, $\le 7$ unique lock
    ///   buckets, no `moves`/`rebase`): acquires `tx_commit_sem.read()`, locks
    ///   only the touched `Cache.buckets` in strictly ascending order
    ///   (`lock_nested(0..k)`), locks touched `Locks.buckets` in strictly
    ///   ascending order, validates every `(loc, gen)` in `read_set` and every
    ///   `(key, mode)` in `keys`, and applies all dirty units atomically.
    /// - Rare wide case ($> 7$ buckets or `moves`/`rebase`): acquires
    ///   `tx_commit_sem.write()` and validates/applies one bucket at a time
    ///   so `lockdep` nesting depth never exceeds 7.
    #[inline(never)]
    pub fn commit_concurrent<L: LockBackend>(
        self,
        cache: &Cache<L>,
        locks: &super::Locks<L>,
        tx_commit_sem: &L::RwLock<()>,
    ) -> Result<Effects, CommitAbort> {
        let has_moves_or_rebase = self
            .x
            .as_ref()
            .is_some_and(|x| !x.moves.is_empty() || !x.rebase.is_empty());

        let mut cb_idxs = [0usize; MAX_NESTED_LOCKS];
        let mut cb_len = 0usize;
        let mut cb_fits = !has_moves_or_rebase;
        if cb_fits {
            for &loc in self
                .read_set
                .keys()
                .chain(self.w.keys())
                .chain(self.tags.keys())
                .chain(self.alts.keys())
            {
                if !sorted_insert_small(&mut cb_idxs, &mut cb_len, cache_bucket_of(loc)) {
                    cb_fits = false;
                    break;
                }
            }
        }

        let mut lb_idxs = [0usize; MAX_NESTED_LOCKS];
        let mut lb_len = 0usize;
        let mut lb_fits = cb_fits;
        if lb_fits && locks.is_enabled() {
            for key in self.keys.keys() {
                if !sorted_insert_small(&mut lb_idxs, &mut lb_len, local_tok_bucket(key)) {
                    lb_fits = false;
                    break;
                }
            }
        }

        if cb_fits && lb_fits {
            self.commit_sharded(
                cache,
                locks,
                tx_commit_sem,
                &cb_idxs,
                cb_len,
                &lb_idxs,
                lb_len,
            )
        } else {
            self.commit_wide(cache, locks, tx_commit_sem)
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn commit_sharded<L: LockBackend>(
        mut self,
        cache: &Cache<L>,
        locks: &super::Locks<L>,
        tx_commit_sem: &L::RwLock<()>,
        cb_idxs: &[usize; MAX_NESTED_LOCKS],
        cb_len: usize,
        lb_idxs: &[usize; MAX_NESTED_LOCKS],
        lb_len: usize,
    ) -> Result<Effects, CommitAbort> {
        // Pure single-bucket read-only ops (e.g. getattr/lookup) need no cross-bucket
        // atomicity against wide transactions, avoiding global rwsem cacheline bounce.
        let need_tx_sem = !(self.w.is_empty()
            && self.qdelta.is_empty()
            && self.tags.is_empty()
            && self.alts.is_empty()
            && self.x.is_none()
            && cb_len <= 1);
        let _tx_rd = need_tx_sem.then(|| tx_commit_sem.read());

        let mut cb_guards: [Option<<L::Mutex<CacheBucket> as CoreMutex<CacheBucket>>::Guard<'_>>;
            MAX_NESTED_LOCKS] = [None, None, None, None, None, None, None];
        for depth in 0..cb_len {
            let idx = cb_idxs.get(depth).copied().unwrap_or(0);
            if let (Some(slot), Some(m)) = (cb_guards.get_mut(depth), cache.buckets.get(idx)) {
                *slot = Some(m.lock_nested(depth as u32));
            }
        }

        // Drop zero-copy read snapshots before applying mutations.
        self.r.clear();

        // Validate tokens while holding cache buckets (order: CACHE_BUCKET -> LOCKS_BUCKET).
        if locks.is_enabled() && lb_len > 0 {
            let mut lb_guards: [Option<
                <L::Mutex<super::LocksBucket> as CoreMutex<super::LocksBucket>>::Guard<'_>,
            >; MAX_NESTED_LOCKS] = [None, None, None, None, None, None, None];
            for depth in 0..lb_len {
                let idx = lb_idxs.get(depth).copied().unwrap_or(0);
                if let (Some(slot), Some(m)) = (lb_guards.get_mut(depth), locks.bucket_lock(idx)) {
                    *slot = Some(m.lock_nested(depth as u32));
                }
            }
            for (&key, &mode) in &self.keys {
                let bidx = local_tok_bucket(&key);
                let pos = lb_idxs
                    .get(..lb_len)
                    .and_then(|s| s.iter().position(|&x| x == bidx));
                let ok = pos
                    .and_then(|p| lb_guards.get(p))
                    .and_then(|g| g.as_deref())
                    .is_some_and(|b| b.covers_at(&key, mode, false));
                if !ok {
                    drop(lb_guards);
                    drop(cb_guards);
                    drop(_tx_rd);
                    self.discard(cache);
                    return Err(CommitAbort::NeedTok(key, mode));
                }
            }
            // Validate read-set generations while still holding both caches & locks.
            for (&loc, &want_gen) in &self.read_set {
                let bidx = cache_bucket_of(loc);
                let pos = cb_idxs
                    .get(..cb_len)
                    .and_then(|s| s.iter().position(|&x| x == bidx));
                let cur = pos
                    .and_then(|p| cb_guards.get(p))
                    .and_then(|g| g.as_deref())
                    .and_then(|b| b.units.get(&loc))
                    .map(|u| u.ver);
                if cur != Some(want_gen) {
                    drop(lb_guards);
                    drop(cb_guards);
                    drop(_tx_rd);
                    self.discard(cache);
                    return Err(CommitAbort::Conflict);
                }
            }
            // Release lock buckets before updating tag indices (strict order:
            // CACHE_BUCKET -> CACHE_TAG, never LOCKS_BUCKET -> CACHE_TAG).
            drop(lb_guards);
        } else {
            for (&loc, &want_gen) in &self.read_set {
                let bidx = cache_bucket_of(loc);
                let pos = cb_idxs
                    .get(..cb_len)
                    .and_then(|s| s.iter().position(|&x| x == bidx));
                let cur = pos
                    .and_then(|p| cb_guards.get(p))
                    .and_then(|g| g.as_deref())
                    .and_then(|b| b.units.get(&loc))
                    .map(|u| u.ver);
                if cur != Some(want_gen) {
                    drop(cb_guards);
                    drop(_tx_rd);
                    self.discard(cache);
                    return Err(CommitAbort::Conflict);
                }
            }
        }

        // Apply dirty writes atomically across the held cache buckets!
        let mut trace_evs = Vec::new();
        let mut written_locs = Vec::new();
        let mut total_old_bytes = 0usize;
        let mut total_new_bytes = 0usize;
        let mut total_old_dirty = 0usize;
        let mut total_new_dirty = 0usize;
        let mut tag_updates: Vec<(Loc, TokenKey, Option<TokenKey>)> = Vec::new();

        for (loc, alt) in core::mem::take(&mut self.alts) {
            if !alt.is_none() {
                cache.has_alts.store(true, Ordering::Release);
            }
            let bidx = cache_bucket_of(loc);
            if let Some(p) = cb_idxs
                .get(..cb_len)
                .and_then(|s| s.iter().position(|&x| x == bidx))
                && let Some(Some(g)) = cb_guards.get_mut(p)
            {
                g.set_alts(loc, alt);
            }
        }

        let unsealed_set = core::mem::take(&mut self.unsealed);
        let created_set = core::mem::take(&mut self.created);
        for (loc, (data, kind)) in core::mem::take(&mut self.w) {
            let bidx = cache_bucket_of(loc);
            if let Some(p) = cb_idxs
                .get(..cb_len)
                .and_then(|s| s.iter().position(|&x| x == bidx))
                && let Some(Some(g)) = cb_guards.get_mut(p)
            {
                let (ev, ol, nl, od, nd) = cache.put_dirty_in_bucket(
                    g,
                    loc,
                    data,
                    kind,
                    unsealed_set.contains(&loc),
                    created_set.contains(&loc),
                );
                total_old_bytes += ol;
                total_new_bytes += nl;
                total_old_dirty += od;
                total_new_dirty += nd;
                if let Some(e) = ev {
                    trace_evs.push(e);
                }
                written_locs.push(loc);
            }
        }

        for (loc, key) in core::mem::take(&mut self.tags) {
            let bidx = cache_bucket_of(loc);
            if let Some(p) = cb_idxs
                .get(..cb_len)
                .and_then(|s| s.iter().position(|&x| x == bidx))
                && let Some(Some(g)) = cb_guards.get_mut(p)
            {
                if g.loc_key.get(&loc) != Some(&key) {
                    let old = g.loc_key.insert(loc, key);
                    tag_updates.push((loc, key, old));
                }
            } else {
                tag_updates.push((loc, key, None));
            }
        }

        // Update tag reverse indices while holding cache buckets (CACHE_BUCKET -> CACHE_TAG).
        for (loc, key, old) in tag_updates {
            if let Some(tg) = cache.tag_lock(&key) {
                tg.lock().entry(key).or_default().insert(loc);
            }
            if let Some(old_k) = old
                && old_k != key
            {
                cache.untag_key(old_k, loc);
            }
        }

        cache.adjust_bytes(
            total_old_bytes,
            total_new_bytes,
            total_old_dirty,
            total_new_dirty,
        );

        // Notify any in-flight background lockless reads (CACHE_BUCKET -> CACHE_META).
        if cache.rd_running.load(Ordering::Acquire) > 0 {
            for &loc in &written_locs {
                cache.rd_changed(loc);
            }
        }

        drop(cb_guards);
        drop(_tx_rd);

        if total_new_bytes > total_old_bytes {
            cache.evict();
        }

        for ev in trace_evs {
            cache.push_event(ev);
        }
        let x = self.x.map(|b| *b).unwrap_or_default();
        if let Some(p) = x.ifile_root {
            cache.set_ifile_root(Some(p));
        }
        for (key, d) in self.qdelta {
            cache.qpending.add(key, d);
        }
        for ino in x.stale_recs {
            cache.note_stale_rec(ino);
        }
        Ok(Effects {
            zero: self.zero,
            post_zero: x.post_zero,
            commit_first: x.commit_first,
            copy: self.copy,
            data: self.data,
            owners: x.owners,
            short: x.short,
            seg_free: x.seg_free,
            ino_used: x.ino_used,
            ino_delta: x.ino_delta,
            freed: self.freed,
            allocated: self.allocated,
            allocated_disks: x.allocated_disks,
            alloc_hints: x.alloc_hints,
        })
    }

    /// Fallback for rare wide transactions ($> 7$ cache/lock buckets or
    /// `rekey`/`rebase`): serializes under `tx_commit_sem.write()` and locks
    /// one bucket at a time (depth 0).
    #[inline(never)]
    fn commit_wide<L: LockBackend>(
        self,
        cache: &Cache<L>,
        locks: &super::Locks<L>,
        tx_commit_sem: &L::RwLock<()>,
    ) -> Result<Effects, CommitAbort> {
        let _tx_wr = tx_commit_sem.write();
        self.commit_under_exclusive(cache, locks)
    }

    /// Validate and apply while the caller ALREADY holds `tx_commit_sem.write()`
    /// (used by `commit_wide` and the livelock-free OCC fallback attempt).
    #[inline(never)]
    pub fn commit_under_exclusive<L: LockBackend>(
        mut self,
        cache: &Cache<L>,
        locks: &super::Locks<L>,
    ) -> Result<Effects, CommitAbort> {
        self.r.clear();
        if locks.is_enabled() {
            for (&key, &mode) in &self.keys {
                if !locks.covers(&key, mode) {
                    self.discard(cache);
                    return Err(CommitAbort::NeedTok(key, mode));
                }
            }
        }
        for (&loc, &want_gen) in &self.read_set {
            let cur = cache
                .bucket_lock(loc)
                .and_then(|m| m.lock().units.get(&loc).map(|u| u.ver));
            if cur != Some(want_gen) {
                self.discard(cache);
                return Err(CommitAbort::Conflict);
            }
        }
        Ok(self.apply(cache))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn miss_fill_and_overlay() {
        let mut c: Cache = Cache::new(1 << 20);
        let l = Loc::new(1, 4096);
        assert_eq!(c.get(l, 8).err(), Some(FsError::Need));
        let w = c.take_wanted();
        assert_eq!(w.get(&l), Some(&8));
        c.fill(l, vec![1; 8]);
        let mut tx = Tx::default();
        tx.write(&c, l, 8, 2).unwrap()[0] = 9;
        assert_eq!(tx.read(&c, l, 8).unwrap()[0], 9);
        assert_eq!(c.get(l, 8).unwrap()[0], 1, "cache untouched before apply");
        tx.apply(&c);
        assert_eq!(c.get(l, 8).unwrap()[0], 9);
        assert_eq!(c.dirty_bytes(), 8);
        assert_eq!(c.dirty().count(), 1);
        assert_eq!(c.dirty().next().unwrap().base, Some(&[1u8; 8][..]));
        c.mark_all_clean();
        assert_eq!(c.dirty_bytes(), 0);
    }

    #[test]
    fn units_with_copy_in_a_range() {
        let c: Cache = Cache::new(1 << 20);
        let a = Loc::new(1, 0);
        let b = Loc::new(1, 16);
        c.fill(a, vec![1; 16]);
        c.fill(b, vec![2; 16]);
        c.fill(Loc::new(1, 32), vec![3; 16]);
        c.set_alts(a, Alts([Loc::new(2, 64), Loc::NONE]));
        c.set_alts(b, Alts([Loc::new(2, 80), Loc::NONE]));
        let got = |c: &Cache, at: Loc, len: u64| -> Vec<u8> {
            let mut v: Vec<u8> = c
                .units_with_copy_in(at, len)
                .iter()
                .map(|(d, _)| d[0])
                .collect();
            v.sort_unstable();
            v
        };
        assert_eq!(got(&c, a, 32), vec![1, 2]);
        assert_eq!(got(&c, Loc::new(2, 64), 32), vec![1, 2]);
        assert_eq!(got(&c, Loc::new(2, 80), 16), vec![2]);
        assert!(got(&c, Loc::new(2, 96), 16).is_empty());
    }

    #[test]
    fn eviction_keeps_dirty() {
        let c: Cache = Cache::new(16);
        let mut tx = Tx::default();
        tx.create(Loc::new(1, 0), 16, 2);
        tx.apply(&c);
        for i in 1..4 {
            c.fill(Loc::new(1, i * 16), vec![0; 16]);
        }
        assert!(c.contains(Loc::new(1, 0)));
        assert!(!c.contains(Loc::new(1, 16)));
    }

    #[test]
    fn a_read_overtaken_by_a_change_is_stale() {
        let x = Loc::new(1, 0);
        let y = Loc::new(1, 16);

        let c: Cache = Cache::new(1 << 20);
        let t = c.rd_begin(&[x]);
        let mut tx = Tx::default();
        tx.create(y, 16, 2);
        tx.apply(&c);
        assert!(c.rd_end(x, t));
        assert_eq!(c.rd_running(), 0);

        let c: Cache = Cache::new(16);
        let t = c.rd_begin(&[x]);
        let mut tx = Tx::default();
        tx.create(x, 16, 2);
        tx.apply(&c);
        c.mark_all_clean();
        c.fill(y, vec![0; 16]);
        assert!(!c.contains(x), "evicted");
        assert!(!c.rd_end(x, t));

        let c: Cache = Cache::new(1 << 20);
        let key = TokenKey::InodeObj { ino: 9 };
        c.tag(x, key);
        let t = c.rd_begin(&[x]);
        c.drop_key(&key).unwrap();
        assert!(!c.rd_end(x, t));

        let c: Cache = Cache::new(1 << 20);
        let t = c.rd_begin(&[x, y]);
        c.forget_range(1, 8, 16);
        assert!(c.rd_end(x, t), "not in the range");
        assert!(!c.rd_end(y, t), "in the range");
        let t = c.rd_begin(&[x]);
        c.forget_range(1, 8, 16);
        assert!(c.rd_end(x, t));
        let t = c.rd_begin(&[x]);
        c.rekey(Loc::new(1, 0), Loc::new(2, 0), 16);
        assert!(!c.rd_end(x, t));
        let t = c.rd_begin(&[x]);
        c.drop_clean();
        assert!(!c.rd_end(x, t));

        let c: Cache = Cache::new(1 << 20);
        let t1 = c.rd_begin(&[x]);
        c.forget(x);
        let t2 = c.rd_begin(&[x]);
        assert!(c.rd_end(x, t2));
        assert!(!c.rd_end(x, t1));
        assert_eq!(c.rd_running(), 0);
    }

    #[test]
    fn dirty_index_tracks_put_rekey_and_clean() {
        let mut c: Cache = Cache::new(1 << 20);
        let a = Loc::new(1, 0);
        let b = Loc::new(1, 64);
        let b_moved = Loc::new(2, 64);
        c.fill(a, vec![0; 16]);
        assert_eq!(c.dirty().count(), 0);
        assert!(!c.any_dirty_untagged());

        let mut tx = Tx::default();
        tx.create(b, 16, 2);
        tx.apply(&c);
        assert_eq!(c.dirty().map(|d| d.loc).collect::<Vec<_>>(), vec![b]);
        assert!(c.any_dirty_untagged());

        c.tag(b, TokenKey::InodeObj { ino: 7 });
        assert!(!c.any_dirty_untagged());

        c.rekey(Loc::new(1, 64), Loc::new(2, 64), 16);
        assert_eq!(c.dirty().map(|d| d.loc).collect::<Vec<_>>(), vec![b_moved]);

        c.mark_all_clean_pinned();
        assert_eq!(c.dirty().count(), 0);
        assert!(!c.any_dirty_untagged());
        c.unpin();

        let mut tx2 = Tx::default();
        tx2.create(a, 16, 2);
        tx2.apply(&c);
        assert_eq!(c.dirty().count(), 1);
        c.mark_all_clean();
        assert_eq!(c.dirty().count(), 0);

        let mut tx3 = Tx::default();
        tx3.create(a, 16, 2);
        tx3.apply(&c);
        c.drop_all();
        assert_eq!(c.dirty().count(), 0);
    }

    #[test]
    fn reads_asked_for_keep_their_key() {
        let c: Cache = Cache::new(1 << 20);
        let key = TokenKey::InodeObj { ino: 9 };
        let x = Loc::new(1, 0);
        let y = Loc::new(1, 64);
        c.tag(x, key);
        assert!(!c.key_reading(&key));
        c.want(x, 16).unwrap();
        assert!(c.key_reading(&key));
        assert_eq!(c.take_wanted().len(), 1);
        assert!(!c.key_reading(&key));
        c.fill(y, vec![0; 16]);
        c.tag(y, key);
        c.drop_clean();
        assert_eq!(c.key_of(x), Some(key));
        assert_eq!(c.key_of(y), None, "its unit went");
        let t = c.rd_begin(&[x]);
        assert!(c.key_reading(&key));
        c.rd_end(x, t);
        assert!(!c.key_reading(&key));

        c.want(x, 16).unwrap();
        c.want(y, 16).unwrap();
        c.unwant_range(x, 32);
        assert_eq!(c.take_wanted().keys().copied().collect::<Vec<_>>(), [y]);
    }

    #[test]
    fn busy_untagged_and_matching_track_dirty_and_pinned_units() {
        let c: Cache = Cache::new(1 << 20);
        let a = Loc::new(1, 0);
        let b = Loc::new(1, 64);
        let ka = TokenKey::InodeObj { ino: 100 };
        let kb = TokenKey::InodeObj { ino: 200 };

        assert!(!c.has_pinned());
        assert!(!c.any_busy_untagged());
        assert!(!c.any_busy_matching(|_| true));

        // Dirty tagged unit: matches its own key, not another key, not untagged.
        let mut tx = Tx::default();
        tx.create(a, 16, 2);
        tx.apply(&c);
        c.tag(a, ka);
        assert!(!c.any_busy_untagged());
        assert!(c.any_busy_matching(|k| *k == ka));
        assert!(!c.any_busy_matching(|k| *k == kb));

        // Pin via in-flight commit: dirty_bytes is 0, but has_pinned is true and
        // `ka` remains busy while `kb` does not.
        c.mark_all_clean_pinned();
        assert!(c.has_pinned());
        assert!(!c.any_busy_untagged());
        assert!(c.any_busy_matching(|k| *k == ka));
        assert!(!c.any_busy_matching(|k| *k == kb));
        c.unpin();
        assert!(!c.has_pinned());
        assert!(!c.any_busy_matching(|k| *k == ka));

        // Untagged pinned unit must be reported by both helpers and any_unsettled.
        let mut tx2 = Tx::default();
        tx2.create(b, 16, 2);
        tx2.apply(&c);
        c.mark_all_clean_pinned();
        assert!(c.has_pinned());
        assert!(c.any_busy_untagged());
        assert!(c.any_unsettled());
        assert!(c.any_busy_matching(|_| false));
        c.unpin();
        assert!(!c.has_pinned());
        assert!(!c.any_busy_untagged());
    }
}

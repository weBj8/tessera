//! Metadata block cache and transactions.
//!
//! The core never performs I/O. Every metadata *unit* (a whole metadata
//! block, or one inode record) is addressed by a [`Loc`] and stored across
//! [`CACHE_BUCKETS`] (64) hash buckets in [`Cache`] (§11.2). A miss records
//! the read and fails the operation with [`FsError::Need`]; the embedder
//! performs the queued reads, feeds the bytes back with [`Cache::fill`] and
//! re-runs the operation from the start. Operations therefore never block
//! and never run with half-applied state: all changes go into a [`Tx`]
//! overlay that is only merged into the cache (as dirty units) when the
//! operation succeeds.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};

use alloc::vec;
use alloc::vec::Vec;
use tess_proto::types::TokenKey;

use super::FsError;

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
    data: Vec<u8>,
    /// Clean on-disk image saved when an existing cached unit is first
    /// dirtied, used by the physiological redo log (`UnitPatch`, §8.1) to
    /// emit compact byte-span deltas instead of full 64 KiB block images.
    /// `None` for clean units or freshly created units (`Tx::create`).
    base: Option<Vec<u8>>,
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

/// Sharded accumulator for pending quota usage deltas (§11.2, §16.3).
#[derive(Debug)]
pub struct QuotaPending {
    shards: Vec<BTreeMap<(u8, u32), QDelta>>,
    count: usize,
}

impl Default for QuotaPending {
    fn default() -> Self {
        Self::new()
    }
}

impl QuotaPending {
    pub fn new() -> Self {
        let mut shards = Vec::with_capacity(QUOTA_SHARDS);
        for _ in 0..QUOTA_SHARDS {
            shards.push(BTreeMap::new());
        }
        Self { shards, count: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn get(&self, key: &(u8, u32)) -> Option<&QDelta> {
        self.shards.get(quota_shard_of(key.0, key.1))?.get(key)
    }

    pub fn remove(&mut self, key: &(u8, u32)) -> Option<QDelta> {
        let out = self
            .shards
            .get_mut(quota_shard_of(key.0, key.1))?
            .remove(key);
        if out.is_some() {
            self.count -= 1;
        }
        out
    }

    pub fn add(&mut self, key: (u8, u32), d: QDelta) {
        if let Some(shard) = self.shards.get_mut(quota_shard_of(key.0, key.1)) {
            let existed = shard.contains_key(&key);
            let e = shard.entry(key).or_insert(QDelta {
                bytes: 0,
                inodes: 0,
                ..d
            });
            e.bytes = e.bytes.wrapping_add(d.bytes);
            e.inodes = e.inodes.wrapping_add(d.inodes);
            if !existed {
                self.count += 1;
            }
        }
    }

    pub fn clear(&mut self) {
        for s in &mut self.shards {
            s.clear();
        }
        self.count = 0;
    }

    pub fn iter(&self) -> impl Iterator<Item = (&(u8, u32), &QDelta)> {
        self.shards.iter().flat_map(|s| s.iter())
    }

    pub fn keys(&self) -> impl Iterator<Item = &(u8, u32)> {
        self.shards.iter().flat_map(|s| s.keys())
    }

    pub fn iter_kind(&self, k: u8) -> impl Iterator<Item = (u32, &QDelta)> {
        self.shards
            .iter()
            .flat_map(move |s| s.range((k, 0)..=(k, u32::MAX)).map(|(&(_, id), d)| (id, d)))
    }
}

/// One hash bucket of the metadata cache (§11.2).
#[derive(Debug, Default)]
struct CacheBucket {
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
}

/// Spare unit buffers kept by a [`Cache`].
const SPARE_BUFS: usize = 32;
/// Smaller buffers are not worth keeping.
const SPARE_MIN: usize = 512;

pub struct Cache {
    /// Inode file block → disk address, as mapped while this node held
    /// the inode file's token (`InodeObj { ino: INODE_FILE }`).
    pub ifile: BTreeMap<u64, tess_format::addr::BlockPtr>,
    /// Block 0 of the inode file with copies added or freed by a metadata
    /// repair, until the descriptor names them (`Fs::desc_names_changed`).
    pub ifile_root: Option<tess_format::addr::BlockPtr>,
    /// Buffers of dropped units, reused for transaction copies.
    spare: Vec<Vec<u8>>,
    /// Quota usage changes of applied operations, sharded by `(kind, id)`.
    pub qpending: QuotaPending,
    /// 64 hash buckets partitioned by [`cache_bucket_of`] (§11.2).
    buckets: Vec<CacheBucket>,
    /// Units read again copy by copy after one failed its check (§12.7).
    pub retry: BTreeMap<Loc, (u8, Alts)>,
    /// Copies found bad and rewritten from the good one read after them.
    pub heal: Vec<(Loc, Vec<u8>)>,
    /// Inodes allocated from a record that was not free with an empty
    /// tail (made so, [`Cache::note_stale_rec`]): the embedder logs them.
    pub stale_recs: Vec<u64>,
    /// Reads requested by failed operations: loc → length.
    wanted: BTreeMap<Loc, u32>,
    /// Reads running without the mount lock ([`Cache::rd_begin`]).
    rd: alloc::boxed::Box<RdState>,
    /// Version clock of metadata blocks (`BlockHeader::lsn`, §7.9).
    pub vclock: u64,
    /// Debugging (`Fs::set_trace`).
    pub trace: bool,
    pub events: Vec<MetaEvent>,
    seen: BTreeMap<Loc, (tess_format::block::Peek, u64)>,
    /// Eviction rotor across the 64 buckets.
    evict_rotor: usize,
    bytes: usize,
    dirty_bytes: usize,
    cap: usize,
    /// Reverse index: token key -> units covered by it (§9.1).
    tags: BTreeMap<TokenKey, BTreeSet<Loc>>,
}

impl Cache {
    pub fn new(cap: usize) -> Self {
        let mut buckets = Vec::with_capacity(CACHE_BUCKETS);
        for _ in 0..CACHE_BUCKETS {
            buckets.push(CacheBucket::default());
        }
        Self {
            ifile: BTreeMap::new(),
            spare: Vec::new(),
            qpending: QuotaPending::new(),
            buckets,
            tags: BTreeMap::new(),
            ifile_root: None,
            retry: BTreeMap::new(),
            heal: Vec::new(),
            stale_recs: Vec::new(),
            vclock: 0,
            trace: false,
            events: Vec::new(),
            seen: BTreeMap::new(),
            wanted: BTreeMap::new(),
            rd: alloc::boxed::Box::default(),
            evict_rotor: 0,
            bytes: 0,
            dirty_bytes: 0,
            cap,
        }
    }

    #[inline]
    fn bucket(&self, loc: Loc) -> Option<&CacheBucket> {
        self.buckets.get(cache_bucket_of(loc))
    }

    #[inline]
    fn bucket_mut(&mut self, loc: Loc) -> Option<&mut CacheBucket> {
        self.buckets.get_mut(cache_bucket_of(loc))
    }

    /// Pure shared read-only lookup for concurrent `&Fs` fast paths (§11.2):
    /// returns `Some(&[u8])` iff `loc` is cached with exact length `len` and
    /// does not mutate any cache state.
    #[inline]
    pub fn get_ro(&self, loc: Loc, len: usize) -> Option<&[u8]> {
        let u = self.bucket(loc)?.units.get(&loc)?;
        if u.data.len() == len {
            Some(&u.data)
        } else {
            None
        }
    }

    /// Pure shared read-only lookup requiring the unit's CRC to have been
    /// verified already.
    #[inline]
    pub fn get_verified_ro(&self, loc: Loc, len: usize) -> Option<&[u8]> {
        let u = self.bucket(loc)?.units.get(&loc)?;
        if u.verified && u.data.len() == len {
            Some(&u.data)
        } else {
            None
        }
    }

    /// The cached bytes of `loc`, or queue a read of `len` bytes.
    pub fn get(&mut self, loc: Loc, len: usize) -> Result<&[u8], FsError> {
        let present = self.bucket(loc).is_some_and(|b| b.units.contains_key(&loc));
        if !present {
            self.want(loc, len)?;
            return Err(FsError::Need);
        }
        match self.bucket(loc).and_then(|b| b.units.get(&loc)) {
            Some(u) if u.data.len() == len => Ok(&u.data),
            _ => Err(FsError::Corrupt),
        }
    }

    /// The unit at `loc` has other copies `alt` (or none).
    pub fn set_alts(&mut self, loc: Loc, alt: Alts) {
        if let Some(b) = self.bucket_mut(loc) {
            b.set_alts(loc, alt);
        }
    }

    /// The block at `first` (`len` bytes) has the other copies `alt` now:
    /// every cached unit inside it (inode records, shadow records) takes
    /// them, so its writes go to the new copies too.
    pub fn rebase_alts(&mut self, first: Loc, len: u64, alt: Alts) {
        let end = Loc::new(first.disk, first.off + len);
        let mut keys = Vec::new();
        for b in &self.buckets {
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
        self.bucket(loc).map_or(Alts::NONE, |b| b.alts_of(loc))
    }

    /// Record that `loc` is covered by token `key`.
    pub fn tag(&mut self, loc: Loc, key: TokenKey) {
        let old = self
            .bucket_mut(loc)
            .and_then(|b| b.loc_key.insert(loc, key));
        if let Some(old) = old {
            if old == key {
                return;
            }
            self.untag_key(old, loc);
        }
        self.tags.entry(key).or_default().insert(loc);
    }

    fn untag_key(&mut self, key: TokenKey, loc: Loc) {
        if let Some(set) = self.tags.get_mut(&key) {
            set.remove(&loc);
            if set.is_empty() {
                self.tags.remove(&key);
            }
        }
    }

    fn untag(&mut self, loc: Loc) {
        if let Some(k) = self.bucket_mut(loc).and_then(|b| b.loc_key.remove(&loc)) {
            self.untag_key(k, loc);
        }
    }

    /// The token `key` was lost: drop the units it covers. `Inval` (and
    /// nothing dropped) if one of them is dirty: changes must be made
    /// durable before a token is given up.
    pub fn drop_key(&mut self, key: &TokenKey) -> Result<(), FsError> {
        if *key
            == (TokenKey::InodeObj {
                ino: crate::fs::geo::sysino::INODE_FILE,
            })
        {
            self.ifile.clear();
        }
        let Some(locs) = self.tags.get(key) else {
            return Ok(());
        };
        if locs.iter().any(|l| {
            self.bucket(*l)
                .is_some_and(|b| b.pinned.contains(l) || b.units.get(l).is_some_and(|u| u.dirty))
        }) {
            return Err(FsError::Inval);
        }
        let locs = self.tags.remove(key).unwrap_or_default();
        for l in locs {
            self.rd_changed(l);
            let removed = if let Some(b) = self.bucket_mut(l) {
                b.loc_key.remove(&l);
                let u = b.units.remove(&l);
                if let Some(ref u) = u {
                    b.bytes -= u.data.len();
                }
                u
            } else {
                None
            };
            if let Some(u) = removed {
                self.bytes -= u.data.len();
                self.recycle(u.data);
                if let Some(base) = u.base {
                    self.recycle(base);
                }
            }
        }
        Ok(())
    }

    /// Whether a read of a unit `key` covers was asked for and has not
    /// ended: wanted by an operation, or running without the mount lock
    /// ([`Cache::rd_begin`]). The embedder's queue is checked by
    /// [`crate::fs::Fs::tok_reads_pending`].
    pub fn key_reading(&self, key: &TokenKey) -> bool {
        self.tags.get(key).is_some_and(|locs| {
            locs.iter()
                .any(|l| self.wanted.contains_key(l) || self.rd.units.contains_key(l))
        })
    }

    /// Whether `loc` is tagged with `key`.
    pub fn tagged(&self, loc: Loc, key: &TokenKey) -> bool {
        self.key_of(loc).as_ref() == Some(key)
    }

    /// The token covering unit `loc`, if it was read under one.
    pub fn key_of(&self, loc: Loc) -> Option<TokenKey> {
        self.bucket(loc)?.loc_key.get(&loc).copied()
    }

    /// Whether giving up `key` must commit first.
    pub fn key_unsettled(&self, key: &TokenKey) -> bool {
        self.any_unsettled() || self.key_busy(key)
    }

    /// The part of [`Cache::key_unsettled`] no key changes.
    pub fn any_unsettled(&self) -> bool {
        !self.qpending.is_empty() || self.any_dirty_untagged()
    }

    /// A dirty unit no token covers.
    pub fn any_dirty_untagged(&self) -> bool {
        if self.dirty_bytes == 0 {
            return false;
        }
        self.buckets
            .iter()
            .any(|b| b.dirty_locs.iter().any(|l| !b.loc_key.contains_key(l)))
    }

    /// The part of [`Cache::key_unsettled`] about `key` itself.
    pub fn key_busy(&self, key: &TokenKey) -> bool {
        self.tags.get(key).is_some_and(|locs| {
            locs.iter().any(|l| {
                self.bucket(*l).is_some_and(|b| {
                    b.pinned.contains(l) || b.units.get(l).is_some_and(|u| u.dirty)
                })
            })
        })
    }

    pub fn contains(&self, loc: Loc) -> bool {
        self.bucket(loc).is_some_and(|b| b.units.contains_key(&loc))
    }

    /// The block at `old` (`len` bytes) is found at `new` from now on.
    pub fn rekey(&mut self, old: Loc, new: Loc, len: u64) {
        let end = Loc::new(old.disk, old.off + len);
        self.rd_changed_range(old, len);
        self.rd_changed_range(new, len);
        let moved = |l: Loc| Loc::new(new.disk, new.off + (l.off - old.off));
        let mut keys = Vec::new();
        for b in &self.buckets {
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
            let (unit, was_pinned, was_dirty) = if let Some(b) = self.bucket_mut(k) {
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
                let mut replaced_len = 0usize;
                let mut replaced_dirty = 0usize;
                let mut replaced_data = None;
                let mut replaced_base = None;
                if let Some(bs) = u.base.take() {
                    self.recycle(bs);
                }
                if let Some(nb) = self.bucket_mut(nk) {
                    if let Some(x) = nb.units.insert(nk, u) {
                        replaced_len = x.data.len();
                        nb.bytes -= replaced_len;
                        if x.dirty {
                            replaced_dirty = x.data.len();
                            nb.dirty_bytes -= replaced_dirty;
                        }
                        replaced_data = Some(x.data);
                        replaced_base = x.base;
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
                self.bytes -= replaced_len;
                self.dirty_bytes -= replaced_dirty;
                if let Some(d) = replaced_data {
                    self.recycle(d);
                }
                if let Some(bs) = replaced_base {
                    self.recycle(bs);
                }
            }
            if let Some(t) = old_tag {
                self.tag(nk, t);
            }
        }
        for b in &mut self.buckets {
            let alts: Vec<Loc> = b.alts.range(old..end).map(|(k, _)| *k).collect();
            for k in alts {
                b.alts.remove(&k);
            }
        }
        let wanted: Vec<Loc> = self.wanted.range(old..end).map(|(k, _)| *k).collect();
        for k in wanted {
            self.wanted.remove(&k);
        }
    }

    /// Whether the cached block at `loc` passed its CRC check.
    pub fn verified(&self, loc: Loc) -> bool {
        self.bucket(loc)
            .and_then(|b| b.units.get(&loc))
            .is_some_and(|u| u.verified)
    }

    pub fn set_verified(&mut self, loc: Loc) {
        if let Some(u) = self.bucket_mut(loc).and_then(|b| b.units.get_mut(&loc)) {
            u.verified = true;
        }
    }

    /// Queue a read without failing (prefetch).
    pub fn want(&mut self, loc: Loc, len: usize) -> Result<(), FsError> {
        let len = u32::try_from(len).map_err(|_| FsError::Inval)?;
        if !self.contains(loc) {
            self.wanted.insert(loc, len);
        }
        Ok(())
    }

    /// Forget the reads asked for in `[at, at + len)`.
    pub fn unwant_range(&mut self, at: Loc, len: u64) {
        if self.wanted.is_empty() {
            return;
        }
        let end = Loc::new(at.disk, at.off.saturating_add(len));
        let gone: Vec<Loc> = self.wanted.range(at..end).map(|(l, _)| *l).collect();
        for l in gone {
            self.wanted.remove(&l);
        }
    }

    /// Bytes of reads asked for and not queued yet.
    pub fn wanted_bytes(&self) -> usize {
        self.wanted.values().map(|l| *l as usize).sum()
    }

    /// The cache's capacity in bytes.
    pub fn cap(&self) -> usize {
        self.cap
    }

    /// Reads to perform, in disk order.
    pub fn take_wanted(&mut self) -> BTreeMap<Loc, u32> {
        core::mem::take(&mut self.wanted)
    }

    /// Reads of units `locs` start without the mount lock (§8.1).
    pub fn rd_begin(&mut self, locs: &[Loc]) -> u64 {
        self.rd.seq += 1;
        for l in locs {
            self.rd.units.entry(*l).or_insert((0, 0)).0 += 1;
        }
        self.rd.seq
    }

    /// A read of `loc` begun at `start` ended.
    pub fn rd_end(&mut self, loc: Loc, start: u64) -> bool {
        let Some(e) = self.rd.units.get_mut(&loc) else {
            return false;
        };
        let current = e.1 < start && self.rd.all < start;
        e.0 -= 1;
        if e.0 == 0 {
            self.rd.units.remove(&loc);
        }
        current
    }

    /// Units being read without the mount lock.
    pub fn rd_running(&self) -> usize {
        self.rd.units.len()
    }

    fn rd_changed(&mut self, loc: Loc) {
        if let Some(e) = self.rd.units.get_mut(&loc) {
            self.rd.seq += 1;
            e.1 = self.rd.seq;
        }
    }

    fn rd_changed_range(&mut self, at: Loc, len: u64) {
        if self.rd.units.is_empty() {
            return;
        }
        self.rd.seq += 1;
        let t = self.rd.seq;
        for (_, e) in self
            .rd
            .units
            .range_mut(at..Loc::new(at.disk, at.off.saturating_add(len)))
        {
            e.1 = t;
        }
    }

    fn rd_changed_all(&mut self) {
        if !self.rd.units.is_empty() {
            self.rd.seq += 1;
            self.rd.all = self.rd.seq;
        }
    }

    /// Install bytes read from disk. Ignored if the unit is already cached
    /// (a dirty copy is newer than the disk).
    pub fn fill(&mut self, loc: Loc, data: Vec<u8>) {
        if self.contains(loc) {
            return;
        }
        if let Some(p) = tess_format::block::peek(&data) {
            self.vclock = self.vclock.max(p.lsn);
            if self.trace {
                self.note(MetaOp::Read, loc, &p, p.lsn, p.lsn);
            }
        }
        let len = data.len();
        if let Some(b) = self.bucket_mut(loc) {
            b.bytes += len;
            b.units.insert(
                loc,
                Unit {
                    data,
                    base: None,
                    dirty: false,
                    verified: false,
                    kind: 0,
                    unsealed: false,
                },
            );
            b.fifo.push_back(loc);
        }
        self.bytes += len;
        self.evict();
    }

    fn evict(&mut self) {
        let mut empty_streak = 0usize;
        while self.bytes > self.cap && empty_streak < CACHE_BUCKETS {
            let idx = self.evict_rotor & (CACHE_BUCKETS - 1);
            self.evict_rotor = self.evict_rotor.wrapping_add(1);
            let popped = self.buckets.get_mut(idx).and_then(|b| {
                while let Some(loc) = b.fifo.pop_front() {
                    if loc.is_none() {
                        continue;
                    }
                    if b.units.get(&loc).is_some_and(|u| !u.dirty)
                        && !b.pinned.contains(&loc)
                        && let Some(u) = b.units.remove(&loc)
                    {
                        b.bytes -= u.data.len();
                        if !b.alts.is_empty() {
                            b.alts.remove(&loc);
                        }
                        return Some((loc, u));
                    }
                }
                None
            });
            if let Some((loc, u)) = popped {
                empty_streak = 0;
                self.bytes -= u.data.len();
                self.recycle(u.data);
                if let Some(base) = u.base {
                    self.recycle(base);
                }
                self.untag(loc);
            } else {
                empty_streak += 1;
            }
        }
    }

    /// Store a modified unit as dirty. `fresh`: created from scratch by
    /// `Tx::create` (no clean on-disk base to diff against).
    fn put_dirty(&mut self, loc: Loc, data: Vec<u8>, kind: u16, unsealed: bool, fresh: bool) {
        self.rd_changed(loc);
        let len = data.len();
        let (was_unsealed, trace_base) =
            self.bucket(loc)
                .and_then(|b| b.units.get(&loc))
                .map_or((false, Some(0u64)), |u| {
                    let tb = if self.trace && !u.dirty {
                        Some(tess_format::block::peek(&u.data).map_or(0, |p| p.lsn))
                    } else {
                        None
                    };
                    (u.dirty && u.unsealed, tb)
                });
        if self.trace
            && let Some(base) = trace_base
            && let Some(p) = tess_format::block::peek(&data)
        {
            self.push_event(MetaEvent {
                what: MetaOp::Dirty,
                loc,
                block_type: p.block_type,
                owner: p.owner_ino,
                logical: p.logical,
                base,
                lsn: 0,
            });
        }
        let mut recycle_data = None;
        let mut recycle_base = None;
        let mut old_len = 0usize;
        let mut old_dirty_len = 0usize;
        if let Some(b) = self.bucket_mut(loc) {
            let old = b.units.remove(&loc);
            let kept_base = match old {
                Some(u) => {
                    old_len = u.data.len();
                    b.bytes -= old_len;
                    if u.dirty {
                        old_dirty_len = u.data.len();
                        b.dirty_bytes -= old_dirty_len;
                        recycle_data = Some(u.data);
                        if fresh {
                            recycle_base = u.base;
                            None
                        } else {
                            u.base
                        }
                    } else if fresh {
                        recycle_data = Some(u.data);
                        recycle_base = u.base;
                        None
                    } else {
                        // Move clean on-disk bytes into `base` with zero memcpy
                        // for physiological redo (`UnitPatch`, §8.1).
                        recycle_base = u.base;
                        if u.data.len() == len {
                            Some(u.data)
                        } else {
                            recycle_data = Some(u.data);
                            None
                        }
                    }
                }
                None => None,
            };
            b.units.insert(
                loc,
                Unit {
                    data,
                    base: kept_base,
                    dirty: true,
                    verified: true,
                    kind,
                    unsealed: unsealed || was_unsealed,
                },
            );
            b.bytes += len;
            b.dirty_bytes += len;
            b.dirty_locs.insert(loc);
        }
        self.bytes = self.bytes - old_len + len;
        self.dirty_bytes = self.dirty_bytes - old_dirty_len + len;
        if let Some(d) = recycle_data {
            self.recycle(d);
        }
        if let Some(bs) = recycle_base {
            self.recycle(bs);
        }
    }

    /// Keep a dropped unit's buffer for [`Cache::copy_of`].
    fn recycle(&mut self, v: Vec<u8>) {
        if v.capacity() < SPARE_MIN {
            return;
        }
        if self.spare.len() < SPARE_BUFS {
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

    /// A copy of the cached unit at `loc` (`len` bytes), in a reused buffer.
    pub fn copy_of(&mut self, loc: Loc, len: usize) -> Result<Vec<u8>, FsError> {
        let i = self
            .spare
            .iter()
            .enumerate()
            .filter(|(_, v)| v.capacity() >= len && v.capacity() / 2 <= len)
            .min_by_key(|(_, v)| v.capacity())
            .map(|(i, _)| i);
        let mut v = match i {
            Some(i) => self.spare.swap_remove(i),
            None => Vec::new(),
        };
        v.clear();
        match self.get(loc, len) {
            Ok(src) => {
                v.extend_from_slice(src);
                Ok(v)
            }
            Err(e) => {
                self.recycle(v);
                Err(e)
            }
        }
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn dirty_bytes(&self) -> usize {
        self.dirty_bytes
    }

    pub fn set_cap(&mut self, cap: usize) {
        self.cap = cap;
        self.evict();
    }

    pub fn dirty(&self) -> impl Iterator<Item = Dirty<'_>> {
        self.buckets.iter().flat_map(|b| {
            b.dirty_locs.iter().filter_map(move |l| {
                let u = b.units.get(l)?;
                u.dirty.then(|| Dirty {
                    loc: *l,
                    alt: b.alts_of(*l),
                    kind: u.kind,
                    data: &u.data,
                    base: u.base.as_deref(),
                })
            })
        })
    }

    /// Compute the CRC of every dirty metadata block changed since it was
    /// last sealed; before the dirty units are written (journal commit).
    pub fn seal_dirty(&mut self) {
        let v = self.vclock + 1;
        let mut stamped = false;
        let mut ev = Vec::new();
        for b in &mut self.buckets {
            for &l in &b.dirty_locs {
                if let Some(u) = b.units.get_mut(&l)
                    && u.dirty
                    && u.unsealed
                {
                    let p = tess_format::block::peek(&u.data);
                    if p.is_some() && tess_format::block::set_lsn(&mut u.data, v).is_ok() {
                        stamped = true;
                    }
                    let _ = tess_format::block::reseal(&mut u.data);
                    u.unsealed = false;
                    if let (true, Some(p)) = (self.trace, p) {
                        ev.push((l, p));
                    }
                }
            }
        }
        if stamped {
            self.vclock = v;
        }
        for (l, p) in ev {
            self.note(MetaOp::Write, l, &p, p.lsn, v);
        }
    }

    /// Turn tracing on or off (off forgets what was seen).
    pub fn set_trace(&mut self, on: bool) {
        self.trace = on;
        if !on {
            self.events.clear();
            self.seen.clear();
        }
    }

    /// Record a traced event; reads of an older version than seen before
    /// are reported as `StaleRead`.
    pub fn note(
        &mut self,
        what: MetaOp,
        loc: Loc,
        p: &tess_format::block::Peek,
        base: u64,
        lsn: u64,
    ) {
        let mut what = what;
        let mut lsn = lsn;
        match self.seen.get(&loc) {
            Some((q, newest)) if q.same_block(p) && what == MetaOp::Read && *newest > p.lsn => {
                what = MetaOp::StaleRead;
                lsn = *newest;
            }
            _ => {}
        }
        let newest = match self.seen.get(&loc) {
            Some((q, n)) if q.same_block(p) => (*n).max(lsn),
            _ => lsn,
        };
        if self.seen.len() >= 1 << 20 {
            self.seen.clear();
        }
        self.seen.insert(loc, (*p, newest));
        self.push_event(MetaEvent {
            what,
            loc,
            block_type: p.block_type,
            owner: p.owner_ino,
            logical: p.logical,
            base,
            lsn,
        });
    }

    /// The record of inode `ino`, free by the inode map, was not a free
    /// record with an empty tail when the inode was allocated (the first
    /// few are kept for the embedder's log).
    pub fn note_stale_rec(&mut self, ino: u64) {
        // Once, however often the operation runs before it gets on.
        if self.stale_recs.len() < 16 && !self.stale_recs.contains(&ino) {
            self.stale_recs.push(ino);
        }
    }

    /// Queue a traced event (dropped past 64k events not taken).
    pub fn push_event(&mut self, e: MetaEvent) {
        if self.events.len() < 1 << 16 {
            self.events.push(e);
        }
    }

    /// After the dirty units reached their home locations.
    pub fn mark_all_clean(&mut self) {
        let mut to_recycle = Vec::new();
        for b in &mut self.buckets {
            for l in core::mem::take(&mut b.dirty_locs) {
                if let Some(u) = b.units.get_mut(&l)
                    && u.dirty
                {
                    u.dirty = false;
                    if let Some(base) = u.base.take() {
                        to_recycle.push(base);
                    }
                    b.fifo.push_back(l);
                }
            }
            b.dirty_bytes = 0;
        }
        self.dirty_bytes = 0;
        for v in to_recycle {
            self.recycle(v);
        }
        self.evict();
    }

    /// [`Cache::mark_all_clean`] for a commit whose home writes run on:
    /// the units are pinned until [`Cache::unpin`].
    pub fn mark_all_clean_pinned(&mut self) {
        let mut to_recycle = Vec::new();
        for b in &mut self.buckets {
            for l in core::mem::take(&mut b.dirty_locs) {
                if let Some(u) = b.units.get_mut(&l)
                    && u.dirty
                {
                    u.dirty = false;
                    if let Some(base) = u.base.take() {
                        to_recycle.push(base);
                    }
                    b.pinned.insert(l);
                }
            }
            b.dirty_bytes = 0;
        }
        self.dirty_bytes = 0;
        for v in to_recycle {
            self.recycle(v);
        }
    }

    /// The pinned units are home: evictable again.
    pub fn unpin(&mut self) {
        for b in &mut self.buckets {
            for l in core::mem::take(&mut b.pinned) {
                if b.units.get(&l).is_some_and(|u| !u.dirty) {
                    b.fifo.push_back(l);
                }
            }
        }
        self.evict();
    }

    /// Remove the clean unit at `loc` and return its bytes.
    pub fn take(&mut self, loc: Loc) -> Option<Vec<u8>> {
        self.rd_changed(loc);
        let removed = {
            let b = self.bucket_mut(loc)?;
            if !b.units.get(&loc).is_some_and(|u| !u.dirty) || b.pinned.contains(&loc) {
                return None;
            }
            let u = b.units.remove(&loc)?;
            b.bytes -= u.data.len();
            if !b.alts.is_empty() {
                b.alts.remove(&loc);
            }
            u
        };
        self.bytes -= removed.data.len();
        self.untag(loc);
        if let Some(base) = removed.base {
            self.recycle(base);
        }
        Some(removed.data)
    }

    pub fn forget(&mut self, loc: Loc) {
        self.rd_changed(loc);
        let removed = if let Some(b) = self.bucket_mut(loc) {
            if b.units.get(&loc).is_some_and(|u| !u.dirty) && !b.pinned.contains(&loc) {
                let u = b.units.remove(&loc);
                if let Some(ref u) = u {
                    b.bytes -= u.data.len();
                }
                u
            } else {
                None
            }
        } else {
            None
        };
        if let Some(u) = removed {
            self.bytes -= u.data.len();
            self.untag(loc);
            if let Some(base) = u.base {
                self.recycle(base);
            }
        }
    }

    /// The unit at `loc` (`len` bytes) failed its check: read it again from
    /// its next copy not in `skip`.
    pub fn retry_copy(&mut self, loc: Loc, len: usize, skip: impl Fn(u32) -> bool) -> bool {
        let (mut tried, alt) = self
            .retry
            .get(&loc)
            .copied()
            .unwrap_or((0, self.alts_of(loc)));
        if alt.is_none() {
            return false;
        }
        let copies: Vec<Loc> = core::iter::once(loc).chain(alt.iter().copied()).collect();
        loop {
            tried += 1;
            let Some(c) = copies.get(usize::from(tried) - 1) else {
                self.retry.remove(&loc);
                return false;
            };
            if !skip(c.disk) {
                break;
            }
        }
        self.retry.insert(loc, (tried, alt));
        self.forget(loc);
        let _ = self.want(loc, len);
        true
    }

    /// The cached units (their data and block type) starting in `[at, at + len)`.
    pub fn units_with_copy_in(&self, at: Loc, len: u64) -> Vec<(&[u8], u16)> {
        let end = Loc::new(at.disk, at.off + len);
        let mut out = Vec::new();
        for b in &self.buckets {
            for (_, u) in b.units.range(at..end) {
                out.push((u.data.as_slice(), u.kind));
            }
        }
        if out.is_empty() {
            let inside = |l: &Loc| l.disk == at.disk && l.off >= at.off && l.off < end.off;
            for b in &self.buckets {
                for (loc, a) in &b.alts {
                    if a.iter().any(inside)
                        && let Some(u) = b.units.get(loc)
                    {
                        out.push((u.data.as_slice(), u.kind));
                    }
                }
            }
        }
        out
    }

    /// The unit at `loc` (`len` bytes) passed its check after copies before it failed.
    #[inline(never)]
    pub fn healed(&mut self, loc: Loc, len: usize, skip: &dyn Fn(u32) -> bool) {
        let Some((tried, alt)) = self.retry.remove(&loc) else {
            return;
        };
        let Some(good) = self
            .bucket(loc)
            .and_then(|b| b.units.get(&loc))
            .map(|u| u.data.clone())
        else {
            return;
        };
        if good.len() != len {
            return;
        }
        let copies: Vec<Loc> = core::iter::once(loc).chain(alt.iter().copied()).collect();
        for c in copies.iter().take(usize::from(tried).saturating_sub(1)) {
            if !skip(c.disk) {
                self.heal.push((*c, good.clone()));
            }
        }
    }

    /// The copy the next read of `loc` goes to, if it is being read copy by copy.
    pub fn retry_source(&self, loc: Loc) -> Option<Loc> {
        let (tried, alt) = self.retry.get(&loc)?;
        core::iter::once(loc)
            .chain(alt.iter().copied())
            .nth(usize::from(*tried).checked_sub(1)?)
    }

    pub fn forget_range(&mut self, disk: u32, off: u64, len: u64) {
        self.rd_changed_range(Loc::new(disk, off), len);
        let lo = Loc::new(disk, off);
        let hi = Loc::new(disk, off + len);
        let mut keys = Vec::new();
        for b in &self.buckets {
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
    pub fn drop_all(&mut self) {
        self.rd_changed_all();
        self.ifile.clear();
        self.qpending.clear();
        for b in &mut self.buckets {
            b.units.clear();
            b.alts.clear();
            b.fifo.clear();
            b.pinned.clear();
            b.dirty_locs.clear();
            b.loc_key.clear();
            b.bytes = 0;
            b.dirty_bytes = 0;
        }
        self.tags.clear();
        self.bytes = 0;
        self.dirty_bytes = 0;
        self.wanted.clear();
    }

    /// Drop every clean unit; dirty ones are kept. A location with no
    /// unit keeps its tag: a read asked for under its token may be queued,
    /// and the token is not given up before that read ends
    /// ([`Cache::key_reading`]).
    pub fn drop_clean(&mut self) {
        self.rd_changed_all();
        self.ifile.clear();
        let mut total_bytes = 0usize;
        self.tags.clear();
        for b in &mut self.buckets {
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
                    self.tags.entry(k).or_default().insert(l);
                }
            }
        }
        self.bytes = total_bytes;
        self.wanted.clear();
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
}

/// A subblock range freed by a transaction on `(disk, block)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FreedSpan {
    pub disk: u32,
    pub block: u64,
    pub mask: u32,
    pub whole: bool,
}

/// Side effects of a committed transaction.
pub struct Effects {
    pub zero: Vec<(Loc, Alts, u64)>,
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
}

/// Changes made by one operation, merged into the cache on success.
#[derive(Clone, Default)]
pub struct Tx {
    w: BTreeMap<Loc, (Vec<u8>, u16)>,
    /// Metadata blocks of `w` whose CRC is computed in [`Tx::apply`].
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
    pub seg_free: Vec<((u32, u32), u32)>,
    pub ino_used: Vec<(u32, u32)>,
    pub ino_delta: i64,
    pub allocated_disks: Vec<u32>,
}

impl Tx {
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

    pub fn read<'a>(
        &'a self,
        cache: &'a mut Cache,
        loc: Loc,
        len: usize,
    ) -> Result<&'a [u8], FsError> {
        if let Some((d, _)) = self.w.get(&loc) {
            return if d.len() == len {
                Ok(d)
            } else {
                Err(FsError::Corrupt)
            };
        }
        cache.get(self.src(loc), len)
    }

    /// Writable copy of a unit (copy-on-write from the cache).
    pub fn write(
        &mut self,
        cache: &mut Cache,
        loc: Loc,
        len: usize,
        kind: u16,
    ) -> Result<&mut [u8], FsError> {
        let e = match self.w.entry(loc) {
            alloc::collections::btree_map::Entry::Occupied(e) => e.into_mut(),
            alloc::collections::btree_map::Entry::Vacant(v) => {
                let from = self.x.as_ref().map_or(loc, |x| {
                    x.moves
                        .iter()
                        .find(|(_, n, l)| {
                            loc.disk == n.disk && loc.off >= n.off && loc.off < n.off + l
                        })
                        .map_or(loc, |(o, n, _)| Loc::new(o.disk, o.off + (loc.off - n.off)))
                });
                v.insert((cache.copy_of(from, len)?, kind))
            }
        };
        if e.0.len() == len {
            Ok(&mut e.0)
        } else {
            Err(FsError::Corrupt)
        }
    }

    /// Whether this transaction wrote `loc`.
    pub fn has(&self, loc: Loc) -> bool {
        self.w.contains_key(&loc)
    }

    /// The metadata block at `loc` (in `w`) gets its CRC at apply.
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

    /// Drop an aborted transaction: its unit copies go back to the spare pool.
    #[inline(never)]
    pub fn discard(&mut self, cache: &mut Cache) {
        for (_, (data, _)) in core::mem::take(&mut self.w) {
            cache.recycle(data);
        }
    }

    /// Restore this transaction to `saved`, recycling any unit buffers allocated after.
    #[inline(never)]
    pub fn rollback_to(&mut self, saved: Self, cache: &mut Cache) {
        let old_w = core::mem::take(&mut self.w);
        *self = saved;
        for (loc, (data, _)) in old_w {
            if !self.w.contains_key(&loc) {
                cache.recycle(data);
            }
        }
    }

    /// Merge into the cache; returns the side effects to apply.
    pub fn apply(self, cache: &mut Cache) -> Effects {
        let x = self.x.map(|b| *b).unwrap_or_default();
        for (old, new, len) in &x.moves {
            cache.rekey(*old, *new, *len);
        }
        for (loc, (data, kind)) in self.w {
            let unsealed = self.unsealed.contains(&loc);
            let fresh = self.created.contains(&loc);
            cache.put_dirty(loc, data, kind, unsealed, fresh);
        }
        for (l, len, alt) in &x.rebase {
            cache.rebase_alts(*l, *len, *alt);
        }
        if let Some(p) = x.ifile_root {
            cache.ifile_root = Some(p);
        }
        for (key, d) in self.qdelta {
            cache.qpending.add(key, d);
        }
        Effects {
            zero: self.zero,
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
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn miss_fill_and_overlay() {
        let mut c = Cache::new(1 << 20);
        let l = Loc::new(1, 4096);
        assert_eq!(c.get(l, 8).err(), Some(FsError::Need));
        let w = c.take_wanted();
        assert_eq!(w.get(&l), Some(&8));
        c.fill(l, vec![1; 8]);
        let mut tx = Tx::default();
        tx.write(&mut c, l, 8, 2).unwrap()[0] = 9;
        assert_eq!(tx.read(&mut c, l, 8).unwrap()[0], 9);
        assert_eq!(c.get(l, 8).unwrap()[0], 1, "cache untouched before apply");
        tx.apply(&mut c);
        assert_eq!(c.get(l, 8).unwrap()[0], 9);
        assert_eq!(c.dirty_bytes(), 8);
        assert_eq!(c.dirty().count(), 1);
        assert_eq!(c.dirty().next().unwrap().base, Some(&[1u8; 8][..]));
        c.mark_all_clean();
        assert_eq!(c.dirty_bytes(), 0);
    }

    #[test]
    fn units_with_copy_in_a_range() {
        let mut c = Cache::new(1 << 20);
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
        let mut c = Cache::new(16);
        let mut tx = Tx::default();
        tx.create(Loc::new(1, 0), 16, 2);
        tx.apply(&mut c);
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

        let mut c = Cache::new(1 << 20);
        let t = c.rd_begin(&[x]);
        let mut tx = Tx::default();
        tx.create(y, 16, 2);
        tx.apply(&mut c);
        assert!(c.rd_end(x, t));
        assert_eq!(c.rd_running(), 0);

        let mut c = Cache::new(16);
        let t = c.rd_begin(&[x]);
        let mut tx = Tx::default();
        tx.create(x, 16, 2);
        tx.apply(&mut c);
        c.mark_all_clean();
        c.fill(y, vec![0; 16]);
        assert!(!c.contains(x), "evicted");
        assert!(!c.rd_end(x, t));

        let mut c = Cache::new(1 << 20);
        let key = TokenKey::InodeObj { ino: 9 };
        c.tag(x, key);
        let t = c.rd_begin(&[x]);
        c.drop_key(&key).unwrap();
        assert!(!c.rd_end(x, t));

        let mut c = Cache::new(1 << 20);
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

        let mut c = Cache::new(1 << 20);
        let t1 = c.rd_begin(&[x]);
        c.forget(x);
        let t2 = c.rd_begin(&[x]);
        assert!(c.rd_end(x, t2));
        assert!(!c.rd_end(x, t1));
        assert_eq!(c.rd_running(), 0);
    }

    #[test]
    fn dirty_index_tracks_put_rekey_and_clean() {
        let mut c = Cache::new(1 << 20);
        let a = Loc::new(1, 0);
        let b = Loc::new(1, 64);
        let b_moved = Loc::new(2, 64);
        c.fill(a, vec![0; 16]);
        assert_eq!(c.dirty().count(), 0);
        assert!(!c.any_dirty_untagged());

        let mut tx = Tx::default();
        tx.create(b, 16, 2);
        tx.apply(&mut c);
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
        tx2.apply(&mut c);
        assert_eq!(c.dirty().count(), 1);
        c.mark_all_clean();
        assert_eq!(c.dirty().count(), 0);

        let mut tx3 = Tx::default();
        tx3.create(a, 16, 2);
        tx3.apply(&mut c);
        c.drop_all();
        assert_eq!(c.dirty().count(), 0);
    }

    #[test]
    fn reads_asked_for_keep_their_key() {
        let mut c = Cache::new(1 << 20);
        let key = TokenKey::InodeObj { ino: 9 };
        let x = Loc::new(1, 0);
        let y = Loc::new(1, 64);
        c.tag(x, key);
        assert!(!c.key_reading(&key));
        c.want(x, 16).unwrap();
        assert!(c.key_reading(&key));
        // Queued by the embedder (its queue is checked there).
        assert_eq!(c.take_wanted().len(), 1);
        assert!(!c.key_reading(&key));
        // Dropping the clean cache keeps the key of a read still queued.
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
}
